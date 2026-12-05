"""Manual NFQUEUE experiment. Runs only inside the existing owned SNAT namespace.

observe accepts originals; 65 requires a human-validated, matching observe receipt.
No timers change the test mode. Parent failure removes this worker's queue table.
"""
import argparse
import collections
import ctypes as C
import hashlib
import json
import os
from pathlib import Path
import signal
import socket
import struct
import time

import portal_active_probe as probe
import portal_snat_guard as guard

ROOT=Path(__file__).resolve().parent
RUNTIME=Path('/tmp/portal-bitrate')
TABLE='portal_bitrate_nfq'
QUEUE=296


def fingerprint(settings):
    d=hashlib.sha256(json.dumps(settings,sort_keys=True).encode())
    for name in ('nfq_relay.py','portal_active_probe.py','protocol.py','portal_snat_guard.py'):
        d.update((ROOT/name).read_bytes())
    return d.hexdigest()


def atomic(path,data):
    tmp=path.with_suffix('.new');tmp.write_text(json.dumps(data,indent=2));tmp.chmod(0o600);tmp.replace(path)


def mutate_ip(raw,settings):
    if len(raw)<28 or raw[0]>>4!=4:return None
    h=(raw[0]&15)*4;n=int.from_bytes(raw[2:4],'big')
    if h<20 or n!=len(raw) or n<h+8 or raw[9]!=17:return None
    if int.from_bytes(raw[6:8],'big')&0x3fff:return None
    if raw[12:20]!=socket.inet_aton(settings['portal_ip'])+socket.inet_aton(settings['ps5_ip']):return None
    udp=raw[h:];sport,dport,size,_=struct.unpack('!HHHH',udp[:8])
    if dport!=9296 or size!=len(udp):return None
    new,changed=probe.mutate(udp[8:])
    if not changed:return None
    if len(new)!=len(udp)-8:raise RuntimeError('Unexpected length change')
    udp=udp[:6]+b'\0\0'+new
    pseudo=raw[12:20]+struct.pack('!BBH',0,17,len(udp))
    udp=udp[:6]+struct.pack('!H',probe.checksum(pseudo+udp) or 65535)+udp[8:]
    header=raw[:10]+b'\0\0'+raw[12:h]
    header=header[:10]+struct.pack('!H',probe.checksum(header))+header[12:]
    return header+udp


def queue_document(settings):
    expr=guard.expressions(settings,False)[:4]
    expr += [guard.match({'payload':{'protocol':'ip','field':'protocol'}},17),
             guard.match({'payload':{'protocol':'udp','field':'dport'}},9296),
             {'counter':None},{'queue':{'num':QUEUE,'flags':['bypass']}}]
    return {'nftables':[{'add':{'table':{'family':'ip','name':TABLE}}},
        {'add':{'chain':{'family':'ip','table':TABLE,'name':'forward','type':'filter',
                        'hook':'forward','prio':-10,'policy':'accept'}}},
        {'add':{'rule':{'family':'ip','table':TABLE,'chain':'forward','expr':expr}}}]}


def process_identity(pid):
    return Path('/proc',str(pid),'stat').read_text().rsplit(')',1)[1].split()[19]


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('mode',choices=('observe','65'))
    args=parser.parse_args();os.umask(0o077)
    settings=guard.owned_settings()
    guard.health({'interface':'relay0','ps5_ip':settings['ps5_ip'],'portal_ip':settings['portal_ip']})
    fp=fingerprint(settings)
    if args.mode=='65':
        receipt=json.loads((RUNTIME/'nfq-validated.json').read_text())
        if receipt.get('fingerprint')!=fp or receipt.get('human_picture_controls') is not True or receipt.get('eligible_startups',0)<1 or receipt.get('errors')!=0:
            raise RuntimeError('A matching, human-validated queue baseline is required')
    parent=int((RUNTIME/'engine-pid').read_text());identity=process_identity(parent)
    lib=C.CDLL('libnetfilter_queue.so.1',use_errno=True)
    ptr=C.c_void_p
    cbtype=C.CFUNCTYPE(C.c_int,ptr,ptr,ptr,ptr)
    signatures={
      'nfq_open':([],ptr),'nfq_close':([ptr],C.c_int),
      'nfq_create_queue':([ptr,C.c_uint16,cbtype,ptr],ptr),
      'nfq_destroy_queue':([ptr],C.c_int),
      'nfq_set_mode':([ptr,C.c_uint8,C.c_uint32],C.c_int),
      'nfq_set_queue_flags':([ptr,C.c_uint32,C.c_uint32],C.c_int),
      'nfq_set_queue_maxlen':([ptr,C.c_uint32],C.c_int),
      'nfq_fd':([ptr],C.c_int),
      'nfq_handle_packet':([ptr,ptr,C.c_int],C.c_int),
      'nfq_get_msg_packet_hdr':([ptr],ptr),
      'nfq_get_payload':([ptr,C.POINTER(ptr)],C.c_int),
      'nfq_set_verdict':([ptr,C.c_uint32,C.c_uint32,C.c_uint32,ptr],C.c_int)}
    for name,(params,ret) in signatures.items():
        f=getattr(lib,name);f.argtypes=params;f.restype=ret
    counts=collections.Counter();running=True;error=None;unique=set()
    def stop(*_):
        nonlocal running
        running=False
    for sig in (signal.SIGTERM,signal.SIGINT,signal.SIGHUP):signal.signal(sig,stop)
    def callback(qh,msg,data,context):
        nonlocal error,running
        packet_id=None;replacement=None
        try:
            header=lib.nfq_get_msg_packet_hdr(data)
            if not header:raise RuntimeError('Queue packet identifier missing')
            packet_id=struct.unpack('!I',C.string_at(header,4))[0]
            buf=ptr();n=lib.nfq_get_payload(data,C.byref(buf))
            if n<0:raise RuntimeError('Queue payload unavailable')
            raw=C.string_at(buf,n);counts['queued']+=1;counts['queued_bytes']+=n
            changed=mutate_ip(raw,settings)
            if changed:
                counts['eligible_startups']+=1
                h=(raw[0]&15)*4
                unique.add(hashlib.sha256(raw[h+8:h+34]).hexdigest())
                if args.mode=='65':replacement=C.create_string_buffer(changed);counts['modified']+=1
        except Exception as exc:
            counts['errors']+=1;error=str(exc);running=False
        if packet_id is not None:
            result=lib.nfq_set_verdict(qh,packet_id,1,len(changed) if replacement is not None else 0,replacement)
            if result<0:counts['errors']+=1;error='Queue verdict failed';running=False
        return 0
    cb=cbtype(callback);handle=qh=sock=None;installed=False;next_report=0
    def report(state):
        atomic(RUNTIME/'nfq-status.json',{'state':state,'pid':os.getpid(),'parent':parent,'mode':args.mode,
            'time':time.time(),'fingerprint':fp,'counts':dict(counts),'unique_startups':len(unique),
            'error':error,'limit':'Mutation is not PS5 acceptance, target bitrate, or human validation.'})
    try:
        handle=lib.nfq_open()
        if not handle:raise RuntimeError('Cannot open NFQUEUE')
        qh=lib.nfq_create_queue(handle,QUEUE,cb,None)
        if not qh:raise RuntimeError('Cannot claim the dedicated queue')
        # Normalize GSO/GRO segments before giving them to the unchanged upstream gate.
        # FAIL_OPEN accepts unmodified packets if the userspace queue fills.
        for result in (lib.nfq_set_mode(qh,2,65535),lib.nfq_set_queue_maxlen(qh,2048),lib.nfq_set_queue_flags(qh,5,1)):
            if result<0:raise RuntimeError('Queue configuration failed')
        sock=socket.socket(fileno=os.dup(lib.nfq_fd(handle)));sock.settimeout(.5)
        guard.call('nft','-j','-f','-',input=json.dumps(queue_document(settings)));installed=True
        report('running');print('NFQUEUE READY '+args.mode,flush=True)
        while running:
            if process_identity(parent)!=identity:break
            if time.monotonic()>=next_report:
                report('running');next_report=time.monotonic()+1
            try:data=sock.recv(1048576)
            except socket.timeout:continue
            if not data:break
            buf=C.create_string_buffer(data)
            if lib.nfq_handle_packet(handle,buf,len(data))<0:raise RuntimeError('Queue message failed')
    except Exception as exc:
        error=str(exc);counts['errors']+=1;raise
    finally:
        if installed:guard.call('nft','delete','table','ip',TABLE)
        if sock:sock.close()
        if qh:lib.nfq_destroy_queue(qh)
        if handle:lib.nfq_close(handle)
        report('stopped' if not error else 'failed')

if __name__=='__main__':main()
