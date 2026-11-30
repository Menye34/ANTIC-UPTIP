"""Versioned, code-registered observation adapters. No scanner execution or plugins.

Adapters identify issues; the shared pipeline owns endpoint binding, correlation,
classification, provenance and persistence. Missing scanner risk is never Low.
"""
from dataclasses import dataclass
from hashlib import sha256
import json
import re
from .nikto_profile import validate_plan as validate_nikto_plan
from .zap_profile import validate_plan as validate_zap_plan
from .nikto_findings import classify as legacy_nikto, HEADER_RULES

SEVERITIES = ('Critical', 'High', 'Medium', 'Low', 'Informational', 'Unclassified')
VERSION = 'multi-findings-v1'


def digest(value):
    return sha256(json.dumps(value, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


@dataclass(frozen=True)
class Adapter:
    tool: str
    profile_id: str
    processor: str
    versions: tuple[str, ...]
    observation_type: str
    convert: object
    test_name: str = ''
    validate_plan: object = None


def nikto(data):
    if data.get('tool') != 'Nikto':
        return None
    old = legacy_nikto('http_server_test', data)
    if old:
        # Keep the old rule definitions immutable; their assigned severity is not
        # a severity reported by Nikto. New candidates preserve this distinction.
        return {**old, 'severity': 'Unclassified', 'reported_severity': None, 'confidence': None}
    message = data.get('message')
    if not isinstance(message, str) or not message.strip():
        return None
    if re.search(r'\bdirectory (?:indexing|browsing|listing)\b.*\b(?:enabled|found|possible|appears)\b', message, re.I):
        issue, title = 'directory-listing', 'Directory Listing Enabled'
    elif data.get('test_id') or any(str(v).upper().startswith('CVE-') for v in (data.get('references') if isinstance(data.get('references'), list) else [])):
        issue = 'nikto-observation:' + digest([data.get('test_id'), message])
        title = 'HTTP Server Observation Requires Review'
    else:
        return None
    return {'issue_key': issue, 'title': title, 'severity': 'Unclassified', 'reported_severity': None,
            'confidence': None, 'security_control': issue, 'description': 'Nikto reported: ' + message,
            'impact': 'Impact has not been established. Analyst review is required.',
            'remediation': 'Review the attached observation and validate the condition before selecting remediation.',
            'observed_condition': message, 'detected_issue': message}


# Exact reviewed plugin identities, not broad title/CWE similarity. Do not merge
# the presence of CSP with a weak-CSP alert or a different affected resource.
ZAP_HEADERS = {'10038': 'content-security-policy', '10021': 'x-content-type-options',
               '10035': 'strict-transport-security', '10020': 'x-frame-options'}


def zap(data):
    risk = data.get('reported_risk')
    confidence = data.get('reported_confidence')
    if risk not in SEVERITIES[:-1] or type(confidence) is not int or not 0 <= confidence <= 4 or confidence == 0:
        return None
    plugin = data.get('plugin_id')
    title = data.get('title')
    if not isinstance(plugin, str) or not plugin.isascii() or not plugin.isdigit() or not isinstance(title, str) or not title.strip():
        return None
    header = ZAP_HEADERS.get(plugin)
    missing = re.search(r'\b(?:not set|missing|not present)\b', title, re.I)
    if header and missing:
        if header == 'strict-transport-security' and data.get('scheme') != 'https':
            return None
        issue = 'missing-header:' + header
        title = HEADER_RULES.get(header, {}).get('title', title)
    elif plugin == '10033' and re.search(r'directory (?:browsing|listing)', title, re.I):
        issue, title = 'directory-listing', 'Directory Listing Enabled'
    else:
        issue = 'zap-plugin:' + plugin + ':' + digest([title, data.get('evidence', '')])
    return {'issue_key': issue, 'title': title[:240], 'severity': risk, 'reported_severity': risk,
            'confidence': confidence, 'security_control': header if header and missing else 'ZAP plugin ' + plugin,
            'description': data.get('description') or 'ZAP reported a passive HTTP response alert.',
            'impact': 'Potential impact requires validation in the assessment context.',
            'remediation': data.get('solution') or 'Review the reported condition and validate remediation.',
            'observed_condition': data.get('evidence') or title, 'detected_issue': title}


ADAPTERS = (
    Adapter('Nikto', 'nikto-http-service-restricted', 'nikto-text', ('1', '2', '3'), 'http_server_test', nikto, 'HTTP Server Assessment', validate_nikto_plan),
    Adapter('OWASP ZAP', 'zap-http-passive', 'zap-passive-json', ('1',), 'zap_passive_alert', zap, 'HTTP Response Passive Assessment', validate_zap_plan),
)


def adapter_for(job, processing, observation, adapters=ADAPTERS):
    return next((a for a in adapters if (job.tool, job.profile_id, processing.processor, observation.observation_type)
                 == (a.tool, a.profile_id, a.processor, a.observation_type)
                 and processing.processor_version in a.versions), None)
