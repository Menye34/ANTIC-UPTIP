"""Pure shared-adapter/correlation contracts. No scans, services or database writes."""
from copy import deepcopy
from types import SimpleNamespace as Row
from uuid import uuid4
import pytest
from app.finding_adapters import Adapter, SEVERITIES, nikto, zap
from app.findings_pipeline import convert, classification, groups
from app.finding_views import validate_edit

ASSESSMENT, TARGET = uuid4(), uuid4()


def candidate(tool='Nikto', **changes):
    is_zap = tool == 'OWASP ZAP'
    data = {'tool': tool, 'address': '192.0.2.1', 'port': 80, 'scheme': 'http', 'path': '/',
            'message': 'Suggested security header missing: content-security-policy.',
            'plugin_id': '10038', 'title': 'Content Security Policy (CSP) Header Not Set',
            'reported_risk': 'Medium', 'reported_confidence': 3, 'evidence': 'CSP absent'}
    data.update(changes)
    obs = Row(id=uuid4(), assessment_id=ASSESSMENT, target_id=TARGET, is_partial=False,
              observation_type='zap_passive_alert' if is_zap else 'http_server_test', data=data)
    from app.nikto_profile import plan as nikto_plan
    from app.zap_profile import plan as zap_plan
    job = Row(tool=tool, profile_id='zap-http-passive' if is_zap else 'nikto-http-service-restricted',
              execution_plan=(zap_plan if is_zap else nikto_plan)('192.0.2.1', 80, 'http'))
    processing = Row(processor='zap-passive-json' if is_zap else 'nikto-text', processor_version='1' if is_zap else '3')
    return obs, job, processing


def test_cross_tool_exact_match_deduplicates_and_keeps_source_risk():
    entries = [convert(*candidate()), convert(*candidate('OWASP ZAP'))]
    assert len(groups(entries)) == 1
    result = classification(entries)
    assert result['severity'] == 'Medium' and result['review_status'] == 'Not Required'
    assert entries[0]['reported_severity'] is None
    assert entries[1]['confidence'] == 3


@pytest.mark.parametrize('risk', SEVERITIES[:-1])
def test_reported_risk_not_capped_to_low(risk):
    value = convert(*candidate('OWASP ZAP', reported_risk=risk))
    assert classification([value])['severity'] == risk


def test_nikto_missing_risk_is_unclassified_not_low():
    value = convert(*candidate())
    assert classification([value])['severity'] == 'Unclassified'
    assert classification([value])['review_status'] == 'Needs Review'


def test_conflicting_severity_retains_both_reports_and_requires_review():
    entries = [convert(*candidate('OWASP ZAP')), convert(*candidate('OWASP ZAP', reported_risk='High'))]
    assert len(groups(entries)) == 1
    assert classification(entries)['classification_conflict']
    assert classification(entries)['review_status'] == 'Needs Review'
    assert 'conflict' in classification(entries)['severity_reason']


@pytest.mark.parametrize('change', [{'address': '192.0.2.2'}, {'port': 81}, {'scheme': 'https'},
                                   {'path': '//evil.test/'}, {'path': '/a#b'}, {'path': '/a b'}, {'port': True}])
def test_scope_and_endpoint_are_exact(change):
    assert convert(*candidate(**change)) is None


def test_partial_unknown_processor_and_discovery_do_not_become_findings():
    obs, job, processing = candidate()
    obs.is_partial = True; assert convert(obs, job, processing) is None
    obs.is_partial = False; processing.processor_version = '999'; assert convert(obs, job, processing) is None
    processing.processor_version = '3'; obs.observation_type = 'host_discovery'; assert convert(obs, job, processing) is None
    assert zap({'reported_risk': 'Medium', 'reported_confidence': 0}) is None


def test_different_paths_targets_and_issues_remain_separate():
    first = convert(*candidate())
    other = candidate(path='/admin'); second = convert(*other)
    third = candidate(); third[0].target_id = uuid4()
    assert len(groups([first, second, convert(*third)])) == 3
    assert convert(*candidate('OWASP ZAP', plugin_id='10021', title='X-Content-Type-Options Header Missing'))['key'] != first['key']


def test_generic_new_adapter_uses_the_same_pipeline_without_source_specific_counting():
    obs, job, processing = candidate()
    job.tool = 'Future Tool'; job.profile_id = 'future-profile'; processing.processor = 'future-json'; processing.processor_version = '1'
    obs.observation_type = 'future_issue'
    adapter = Adapter(job.tool, job.profile_id, processing.processor, ('1',), obs.observation_type,
        lambda data: {**nikto({**data, 'tool': 'Nikto'}), 'reported_severity': 'High', 'severity': 'High'})
    record = convert(obs, job, processing, adapters=(adapter,))
    assert record['tool'] == 'Future Tool'
    assert classification([record])['severity'] == 'High'


def test_edit_justification_is_required_without_changing_the_source():
    current = {'severity': 'Medium'}; requested = {'severity': 'High', 'remediation': 'Fix', 'impact': 'Impact'}
    original = deepcopy(current)
    with pytest.raises(ValueError, match='reason'):
        validate_edit(current, requested, '')
    validate_edit(current, requested, 'Additional contextual impact')
    assert current == original


def test_forged_plan_and_foreign_url_do_not_produce_candidates():
    obs, job, processing = candidate('OWASP ZAP')
    job.execution_plan['profile_id'] = 'different-profile'
    assert convert(obs, job, processing) is None
    for url in ('http://192.0.2.2/', 'http://192.0.2.1:81/', 'http://192.0.2.1/admin', 'http://user@192.0.2.1/'):
        assert convert(*candidate('OWASP ZAP', url=url)) is None


@pytest.mark.parametrize('message', [
    'CGI Directory found. See: https://nvd.nist.gov/vuln/detail/CVE-2004-1607',
    'Suggested security header missing: strict-transport-security.',
    'X-Frame-Options header is deprecated and was replaced with Content-Security-Policy.',
    'Server: SimpleHTTP/0.6 Python/3.13.14',
])
def test_test_id_or_cve_reference_is_not_issue_evidence(message):
    assert convert(*candidate(message=message, test_id='123', references=['CVE-2004-1607'])) is None


def test_actual_directory_listing_and_https_hsts_remain_eligible():
    assert convert(*candidate(message='Directory indexing found.')) is not None
    obs, job, processing = candidate(message='Suggested security header missing: strict-transport-security.', scheme='https')
    from app.nikto_profile import plan
    job.execution_plan = plan('192.0.2.1', 80, 'https')
    assert convert(obs, job, processing)['reported_severity'] is None


def test_scanner_html_is_inert_readable_text_and_raw_data_is_preserved():
    from app.scanner_text import readable
    obs, job, processing = candidate('OWASP ZAP', description='<p>Policy &amp; protection.</p><script>bad()</script>', solution='<p>Set CSP.</p><p>Retest.</p>')
    original = deepcopy(obs.data)
    value = convert(obs, job, processing)
    assert value['fields']['description'] == 'Policy & protection.'
    assert value['fields']['remediation'] == 'Set CSP.\nRetest.'
    assert obs.data == original
    assert readable('version < 2') == 'version < 2'


def test_six_severity_chart_reserves_space_for_every_row_and_total():
    from app.report_pdf_layout import build_severity_chart
    from app.report_content import ReportStatistic
    chart = build_severity_chart([ReportStatistic(level, 1) for level in SEVERITIES])
    assert chart[0].height >= 38 + 6 * 28
