"""Resolve implemented recommendation profiles; registration grants no consent."""
from . import nikto_profile, nmap_dns_profile, zap_profile


def for_item(item):
    key = (item.get('suggested_tool'), (item.get('proposed_test') or {}).get('id'))
    if key == ('Nikto', 'http-server-assessment'):
        return nikto_profile
    if key == ('Nmap', 'dns-service-identification'):
        return nmap_dns_profile
    if key == ('OWASP ZAP', 'http-response-passive-assessment'):
        return zap_profile
    raise ValueError('recommended_profile_unsupported')


def for_plan(plan):
    if not isinstance(plan, dict):
        raise ValueError('recommended_profile_unsupported')
    if plan.get('profile_id') == nikto_profile.PROFILE_ID:
        return nikto_profile
    if plan.get('profile_id') == nmap_dns_profile.PROFILE_ID:
        return nmap_dns_profile
    if plan.get('profile_id') == zap_profile.PROFILE_ID:
        return zap_profile
    raise ValueError('recommended_profile_unsupported')
