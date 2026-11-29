"""Normalize bounded ZAP passive alerts without promoting them to findings."""
import json
from .baseline_catalog import fingerprint
from .zap_profile import validate_plan

PROCESSOR = 'zap-passive-json'
VERSION = '1'


def text(value, limit=2048):
    if not isinstance(value, str) or len(value) > limit or '\x00' in value:
        raise ValueError('zap_report_text_invalid')
    return value


def pairs(items):
    result = {}
    for key, value in items:
        if key in result: raise ValueError('zap_report_duplicate_key')
        result[key] = value
    return result


def normalize(content, plan, receipt):
    if not validate_plan(plan) or not isinstance(content, bytes) or not 0 < len(content) <= 5*1024*1024:
        raise ValueError('zap_report_invalid')
    try:
        from hashlib import sha256
        if not isinstance(receipt,bytes) or len(receipt)>4096:raise ValueError('zap_receipt_invalid')
        request=json.loads(receipt,object_pairs_hook=pairs)
        status=request.get('response_status') if isinstance(request,dict) else None
        expected={'schema_version':1,'profile_id':'zap-http-passive','parameter_digest':plan['parameter_digest'],
                  'request_url':plan['endpoint_preview'],'method':'GET','response_status':status,
                  'redirects_followed':False,'passive_queue_drained':True,'report_sha256':sha256(content).hexdigest()}
        if (request!=expected or type(request.get('schema_version')) is not int
                or request.get('redirects_followed') is not False or request.get('passive_queue_drained') is not True
                or type(status) is not int or not 100<=status<=599):
            raise ValueError('zap_receipt_invalid')
        report = json.loads(content, object_pairs_hook=pairs, parse_constant=lambda _: (_ for _ in ()).throw(ValueError('invalid_number')))
    except (UnicodeError, json.JSONDecodeError, RecursionError):
        raise ValueError('zap_report_malformed') from None
    if not isinstance(report, dict) or report.get('@version') != '2.17.0':
        raise ValueError('zap_report_version_invalid')
    sites = report.get('site')
    coverage={'address':plan['target'],'port':plan['port'],'transport':'tcp','url':plan['endpoint_preview'],
              'method':'GET','response_status':status,'interpretation':'root_http_response_only_not_application_identity'}
    coverage_row={'type':'zap_http_response','data':coverage,'deduplication_key':fingerprint(coverage)}
    if sites==[]:return [coverage_row]
    if not isinstance(sites, list) or len(sites) != 1:
        raise ValueError('zap_report_site_unverified')
    site = sites[0]
    if (not isinstance(site, dict) or site.get('@host') != plan['target']
            or str(site.get('@port')) != str(plan['port'])
            or str(site.get('@ssl')).lower() != str(plan['scheme'] == 'https').lower()):
        raise ValueError('zap_report_endpoint_mismatch')
    alerts = site.get('alerts')
    if not isinstance(alerts, list) or len(alerts) > 500:
        raise ValueError('zap_report_alert_limit')
    result = {}; total = 0
    # Canonical target root only; equivalent default port spelling is accepted.
    url = plan['endpoint_preview']
    from urllib.parse import urlsplit
    def same_root(value):
        if not isinstance(value,str) or len(value)>2048 or any(ord(c)<32 for c in value) or '\\' in value:return False
        try:
            parsed=urlsplit(value)
            return (parsed.scheme==plan['scheme'] and parsed.hostname==plan['target']
                    and (parsed.port or (443 if parsed.scheme=='https' else 80))==plan['port']
                    and parsed.path in ('','/') and not parsed.query and not parsed.fragment
                    and parsed.username is None and parsed.password is None)
        except ValueError:return False
    for alert in alerts:
        if not isinstance(alert,dict):raise ValueError('zap_report_alert_invalid')
        plugin = text(alert.get('pluginid'),12)
        if not plugin.isascii() or not plugin.isdigit():raise ValueError('zap_report_plugin_invalid')
        risk = str(alert.get('riskcode')); confidence = str(alert.get('confidence'))
        if risk not in ('0','1','2','3') or confidence not in ('0','1','2','3','4'):
            raise ValueError('zap_report_classification_invalid')
        instances=alert.get('instances')
        if not isinstance(instances,list) or not instances:raise ValueError('zap_report_instances_invalid')
        for instance in instances:
            total+=1
            if total>1000 or not isinstance(instance,dict) or not same_root(instance.get('uri')) or instance.get('method')!='GET':
                raise ValueError('zap_report_instance_outside_plan')
            if instance.get('attack') not in (None,''):
                raise ValueError('zap_report_active_payload_unexpected')
            data={'address':plan['target'],'port':plan['port'],'transport':'tcp','scheme':plan['scheme'],
                  'url':url,'plugin_id':plugin,'title':text(alert.get('alert'),240),
                  'reported_risk':{'0':'Informational','1':'Low','2':'Medium','3':'High'}[risk],
                  'reported_confidence':int(confidence),'description':text(alert.get('desc',''),4096),
                  'solution':text(alert.get('solution',''),4096),'evidence':text(instance.get('evidence',''),2048),
                  'interpretation':'passive_scanner_alert_requires_analyst_validation'}
            key=fingerprint(data)
            if len(json.dumps(data,ensure_ascii=False).encode())>16000:
                raise ValueError('zap_observation_size_limit')
            result[key]={'type':'zap_passive_alert','data':data,'deduplication_key':key}
    return [coverage_row,*[result[key] for key in sorted(result)]]
