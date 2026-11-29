"""Existing exact TCP containment with a private size-limited RAM workspace."""
from contextlib import contextmanager
import os
import tempfile
from .nikto_network_boundary import NamespaceBoundary, HOLDER, rules
from .nmap_adapter import AdapterUnavailable

API_PORT = 8097


class ZapNetworkBoundary(NamespaceBoundary):
    workspace = None

    def socketpair_rules(self, rule, compare):
        # Java NIO uses an anonymous AF_UNIX stream pair for pre-close.
        # It has no pathname/listener and cannot connect to host IPC services.
        # socket(AF_UNIX, ...) remains forbidden by the inherited filter.
        rule('socketpair', compare(0, 1, 1, 0))  # domain != AF_UNIX
        for kind in range(16):
            if kind != 1:
                rule('socketpair', compare(1, 7, 15, kind))
        rule('socketpair', compare(2, 1, 0, 0))  # protocol != 0

    def holder_program(self):
        if not self.workspace:raise AdapterUnavailable('zap_workspace_required')
        # New mount inside the child's private mount namespace, after the
        # inherited tree is made read-only. No host mount or file contents change.
        setup = ("checked(libc.mount(b'tmpfs',"+repr(self.workspace.encode())+",b'tmpfs',2|4|8,b'size=256m,mode=0700'),'zap_workspace')\n"
                 + "os.makedirs("+repr(self.workspace+'/home')+")\n"
                 + "os.makedirs("+repr(self.workspace+'/tmp')+")\n"
                 + "import fcntl,socket,struct\n"
                 + "s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)\n"
                 + "flags=struct.unpack('16sh',fcntl.ioctl(s,0x8913,struct.pack('16sh',b'lo',0))[:18])[1]\n"
                 + "fcntl.ioctl(s,0x8914,struct.pack('16sh',b'lo',flags|1));s.close()\n")
        return HOLDER.replace('print(os.getpid(),flush=True)',setup+'print(os.getpid(),flush=True)')

    def firewall_rules(self,target,port):
        base=rules(target,port)
        # ZAP's per-job control API is reachable only within the child's netns.
        # Keys are ephemeral; no API listener exists in the worker's namespace.
        base=base.replace('meta nfproto ipv6 drop; ct state established,related accept;',
            'meta nfproto ipv6 drop; ct state established,related accept; '
            f'iifname "lo" ip saddr 127.0.0.1 ip daddr 127.0.0.1 tcp dport {API_PORT} accept;')
        return base.replace('chain output { type filter hook output priority 0; policy drop;',
            'chain output { type filter hook output priority 0; policy drop; '
            f'oifname "lo" ip saddr 127.0.0.1 ip daddr 127.0.0.1 tcp dport {API_PORT} accept; '
            f'oifname "lo" ip saddr 127.0.0.1 ip daddr 127.0.0.1 tcp sport {API_PORT} ct state established accept;')

    @contextmanager
    def restrict(self,target,port):
        if self.workspace is not None:raise AdapterUnavailable('zap_workspace_already_active')
        with tempfile.TemporaryDirectory(prefix='uptip-zap-') as directory:
            self.workspace=directory
            try:
                with super().restrict(target,port):yield self
            finally:
                self.workspace=None

    def launch_context(self,plan):
        fds,prepare=super().launch_context(plan)
        def child():
            import resource
            prepare()
            resource.setrlimit(resource.RLIMIT_CORE,(0,0))
            resource.setrlimit(resource.RLIMIT_NOFILE,(256,256))
            resource.setrlimit(resource.RLIMIT_NPROC,(256,256))
            resource.setrlimit(resource.RLIMIT_AS,(3*1024**3,3*1024**3))
            resource.setrlimit(resource.RLIMIT_FSIZE,(16*1024**2,16*1024**2))
            # Child tools cannot leave the supervised job process group.
            import ctypes,ctypes.util,errno
            lib=ctypes.CDLL(ctypes.util.find_library('seccomp') or 'libseccomp.so.2')
            lib.seccomp_init.restype=ctypes.c_void_p
            lib.seccomp_init.argtypes=[ctypes.c_uint32]
            lib.seccomp_syscall_resolve_name.argtypes=[ctypes.c_char_p]
            lib.seccomp_rule_add.argtypes=[ctypes.c_void_p,ctypes.c_uint32,ctypes.c_int,ctypes.c_uint]
            lib.seccomp_load.argtypes=[ctypes.c_void_p]
            lib.seccomp_release.argtypes=[ctypes.c_void_p]
            context=lib.seccomp_init(0x7fff0000)
            if not context:raise OSError('zap_seccomp_failed')
            try:
                for name in (b'setsid',b'setpgid'):
                    number=lib.seccomp_syscall_resolve_name(name)
                    if number<0 or lib.seccomp_rule_add(context,0x00050000|errno.EPERM,number,0):
                        raise OSError('zap_seccomp_failed')
                if lib.seccomp_load(context):raise OSError('zap_seccomp_failed')
            finally:lib.seccomp_release(context)
        return fds,child
