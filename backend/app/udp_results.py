"""Bounded UDP port-state facts; table names are never service identification."""
import xml.etree.ElementTree as ET
from .nmap_udp_profile import plan


def parse_udp(content,target,ports):
    plan(target,ports)
    if not isinstance(content,bytes) or not 0<len(content)<=5*1024*1024:
        raise ValueError('udp_evidence_limit')
    if content.count(b'<!DOCTYPE nmaprun>')==1:content=content.replace(b'<!DOCTYPE nmaprun>',b'',1)
    if b'<!DOCTYPE' in content.upper() or b'<!ENTITY' in content.upper() or b'\x00' in content:
        raise ValueError('unsafe_udp_xml')
    root=None;count=depth=0
    parser=ET.XMLPullParser(events=('start','end'))
    try:
        for offset in range(0,len(content),8192):
            parser.feed(content[offset:offset+8192])
            for event,node in parser.read_events():
                if event=='start':
                    root=node if root is None else root;count+=1;depth+=1
                    if count>2000 or depth>24:raise ValueError('udp_xml_complexity')
                    if node.tag in ('script','hostscript','prescript','postscript','os','trace','hosthint'):
                        raise ValueError('unsupported_udp_result')
                else:depth-=1
        parser.close()
    except ET.ParseError:raise ValueError('malformed_udp_xml') from None
    if root is None or root.tag!='nmaprun' or root.get('scanner')!='nmap':raise ValueError('unexpected_udp_scanner')
    scans=root.findall('scaninfo')
    if len(scans)!=1 or scans[0].get('type')!='udp' or scans[0].get('protocol')!='udp':
        raise ValueError('udp_scan_contract_invalid')
    try:
        scanned=[int(p) for p in scans[0].get('services','').split(',')]
    except ValueError:raise ValueError('udp_scan_contract_invalid') from None
    if sorted(scanned)!=sorted(ports) or scans[0].get('numservices')!=str(len(ports)):
        raise ValueError('udp_scan_contract_invalid')
    finished=root.find('runstats/finished');totals=root.find('runstats/hosts');hosts=root.findall('host')
    if (finished is None or finished.get('exit')!='success' or totals is None or len(hosts)!=1
            or (totals.get('total'),totals.get('up'),totals.get('down'))!=('1','1','0')):
        raise ValueError('incomplete_udp_result')
    host=hosts[0];status=host.find('status')
    if ([a.get('addr') for a in host.findall('address') if a.get('addrtype')=='ipv4']!=[target]
            or status is None or status.get('state')!='up' or host.findall('hostnames/hostname')
            or len(host.findall('ports'))!=1):raise ValueError('udp_target_mismatch')
    # Do not invent per-port states from Nmap's aggregate extraports summaries.
    found=[];seen=set()
    for node in host.findall('ports/port'):
        try:port=int(node.get('portid',''))
        except ValueError:raise ValueError('invalid_udp_port') from None
        states=node.findall('state')
        if node.get('protocol')!='udp' or port not in ports or port in seen or len(states)!=1:
            raise ValueError('udp_port_binding_invalid')
        state=states[0].get('state')
        if state not in ('open','open|filtered','closed','filtered'):raise ValueError('invalid_udp_state')
        seen.add(port)
        # Service labels from nmap-services, banners and versions are ignored.
        found.append({'address':target,'port':port,'state':state,'transport':'udp'})
    aggregate=0
    for node in host.findall('ports/extraports'):
        if node.get('state') not in ('open','open|filtered','closed','filtered'):
            raise ValueError('invalid_udp_aggregate')
        try:count=int(node.get('count',''))
        except ValueError:raise ValueError('invalid_udp_aggregate') from None
        if not 1<=count<=len(ports):raise ValueError('invalid_udp_aggregate')
        aggregate+=count
    if len(found)+aggregate!=len(ports):raise ValueError('incomplete_udp_port_results')
    return found
