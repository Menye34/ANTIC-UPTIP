"""Offline DNS metadata normalization; never infer vulnerabilities from banners."""
import re
import xml.etree.ElementTree as ET
from .baseline_catalog import fingerprint
from .nmap_dns_profile import validate_plan

PROCESSOR = 'nmap-dns-nsid'
VERSION = '1'


def normalize(content, plan):
    if not validate_plan(plan) or not isinstance(content, bytes) or not 0 < len(content) <= 5 * 1024 * 1024:
        raise ValueError('dns_evidence_invalid')
    if content.count(b'<!DOCTYPE nmaprun>') == 1:
        content = content.replace(b'<!DOCTYPE nmaprun>', b'', 1)
    if b'<!DOCTYPE' in content.upper() or b'<!ENTITY' in content.upper() or b'\x00' in content:
        raise ValueError('dns_xml_unsafe')
    parser = ET.XMLPullParser(events=('start', 'end'))
    root, nodes, depth = None, 0, 0
    try:
        for offset in range(0, len(content), 8192):
            parser.feed(content[offset:offset + 8192])
            for action, node in parser.read_events():
                if action == 'start':
                    root = node if root is None else root
                    nodes += 1
                    depth += 1
                    if nodes > 2000 or depth > 24:
                        raise ValueError('dns_xml_limit')
                    if node.tag in ('hostscript', 'prescript', 'postscript', 'os', 'trace', 'hosthint'):
                        raise ValueError('dns_result_type_unsupported')
                else:
                    depth -= 1
        parser.close()
    except ET.ParseError:
        raise ValueError('dns_xml_malformed') from None
    if root is None or root.tag != 'nmaprun' or root.get('scanner') != 'nmap':
        raise ValueError('dns_scanner_invalid')
    finished, totals = root.find('runstats/finished'), root.find('runstats/hosts')
    hosts = root.findall('host')
    if (finished is None or finished.get('exit') != 'success' or totals is None
            or totals.get('total') != '1' or totals.get('up') != '1' or totals.get('down') != '0'
            or len(hosts) != 1):
        raise ValueError('dns_result_incomplete')
    host = hosts[0]
    status = host.find('status')
    ports = host.findall('ports/port')
    if (status is None or status.get('state') != 'up'
            or [a.get('addr') for a in host.findall('address') if a.get('addrtype') == 'ipv4'] != [plan['target']]
            or host.findall('hostnames/hostname') or len(host.findall('ports')) != 1 or len(ports) != 1
            or ports[0].get('protocol') != 'tcp' or ports[0].get('portid') != '53'
            or len(ports[0].findall('state')) != 1 or ports[0].find('state').get('state') != 'open'):
        raise ValueError('dns_endpoint_mismatch')
    scripts = root.findall('.//script')
    if len(scripts) != 1 or scripts[0].get('id') != 'dns-nsid' or scripts[0] not in ports[0].findall('script'):
        raise ValueError('dns_script_result_unavailable')
    script = scripts[0]
    metadata = {}
    for element in script.findall('elem'):
        key, value = element.get('key'), element.text
        if key not in ('id.server', 'bind.version') or key in metadata:
            raise ValueError('dns_metadata_ambiguous')
        if not value or len(value) > 512 or any(ord(c) < 32 or ord(c) == 127 for c in value):
            raise ValueError('dns_metadata_invalid')
        metadata[key] = value
    tables = script.findall('table')
    if tables:
        if len(tables) != 1 or tables[0].get('key') != 'NSID':
            raise ValueError('dns_metadata_ambiguous')
        elements = tables[0].findall('elem')
        values = {e.get('key'): e.text for e in elements}
        if len(elements) != 2 or set(values) != {'raw', 'hex'}:
            raise ValueError('dns_metadata_ambiguous')
        raw, encoded = values['raw'], values['hex']
        if (not isinstance(raw, str) or not isinstance(encoded, str)
                or not re.fullmatch(r'(?:[0-9a-fA-F]{2}){1,256}', encoded)
                or raw.encode('utf-8') != bytes.fromhex(encoded)):
            raise ValueError('dns_nsid_invalid')
        metadata['nsid_hex'] = encoded.lower()
    if not metadata:
        raise ValueError('dns_metadata_unavailable')
    data = {'address': plan['target'], 'port': 53, 'transport': 'tcp',
            'script': 'dns-nsid', 'metadata': metadata,
            'interpretation': 'server_metadata_only_not_a_vulnerability'}
    return [{'type': 'dns_service_metadata', 'data': data, 'deduplication_key': fingerprint(data)}]
