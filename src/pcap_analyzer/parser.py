"""Turn tshark packets into connections, HTTP transactions and TCP events."""
import math
import re
from collections import deque
from dataclasses import dataclass, field

from . import app_settings, causes, privacy, urls
from .stats import Quic
from .tshark import AGG, EVENTS

SYN, ACK, FIN, RST = 0x02, 0x10, 0x01, 0x04
ECE, CWR = 0x40, 0x80
DNS_RCODES = {1: "format_error", 2: "server_failure", 3: "no_such_name", 4: "not_implemented", 5: "refused"}
ICMP_UNREACHABLE = {0: "network", 1: "host", 2: "protocol", 3: "port", 4: "fragmentation_needed", 9: "network_prohibited",
                    10: "host_prohibited", 13: "administratively_prohibited"}
ICMP6_UNREACHABLE = {0: "no_route", 1: "administratively_prohibited", 3: "address", 4: "port"}
MAX_PACKET_ISSUES = 200_000  # one row per packet, so a flood of the same problem cannot fill the memory
TLS_CCS = 20
TLS_ALERT = 21
TLS_DATA = 23
SWITCHING_PROTOCOLS = 101
CIPHERS = {
    0x1301: "TLS_AES_128_GCM_SHA256", 0x1302: "TLS_AES_256_GCM_SHA384", 0x1303: "TLS_CHACHA20_POLY1305_SHA256",
    0xC02B: "ECDHE_ECDSA_AES_128_GCM_SHA256", 0xC02C: "ECDHE_ECDSA_AES_256_GCM_SHA384", 0xC02F: "ECDHE_RSA_AES_128_GCM_SHA256",
    0xC030: "ECDHE_RSA_AES_256_GCM_SHA384", 0xCCA8: "ECDHE_RSA_CHACHA20_POLY1305", 0xCCA9: "ECDHE_ECDSA_CHACHA20_POLY1305",
    0x009C: "RSA_AES_128_GCM_SHA256", 0x009D: "RSA_AES_256_GCM_SHA384", 0x002F: "RSA_AES_128_CBC_SHA", 0x0035: "RSA_AES_256_CBC_SHA",
    0x000A: "RSA_3DES_EDE_CBC_SHA", 0x0005: "RSA_RC4_128_SHA",
}
ALERTS = {0: "close_notify", 10: "unexpected_message", 20: "bad_record_mac", 40: "handshake_failure", 42: "bad_certificate", 43: "unsupported_certificate",
          44: "certificate_revoked", 45: "certificate_expired", 46: "certificate_unknown", 47: "illegal_parameter", 48: "unknown_ca", 49: "access_denied",
          50: "decode_error", 51: "decrypt_error", 70: "protocol_version", 71: "insufficient_security", 80: "internal_error", 90: "user_canceled",
          109: "missing_extension", 112: "unrecognized_name", 116: "certificate_required", 120: "no_application_protocol"}
RTT_INDISTINCT = 0.0005  # below this, timestamps cannot tell near from far
BODY_PREVIEW = 2000
DELAYED_ACK_MIN, DELAYED_ACK_MAX = 0.03, 0.5
SEND_AFTER_ACK = 0.01
MAX_PARTS = 128  # a 64 KB GSO frame cut at a 536 byte MSS
RECENT_WHOLES = 16  # frames still being cut on the next interface, which may interleave
SAME_ID_S = 1.0  # tcpdump -i any sees a packet on each interface it crosses, and a shaper can hold it between them
NO_ID_S = 0.002  # without an IP ID, IPv6 and some stacks, only a very short gap shows a copy
SYN_COPY_S = 0.5  # Linux sends SYN and SYN-ACK with IP ID 0 and resends them after 1 s, which timestamps can show as a little less
NO_BODY_METHODS = ("HEAD", "CONNECT")
NO_BODY_STATUS = (204, 304)
TRACEPARENT = re.compile(r"[0-9a-f]{2}-([0-9a-f]{32})-[0-9a-f]{16}-[0-9a-f]{2}")
# HTTP/2 error codes, RFC 9113 section 7
H2_ERRORS = ("NO_ERROR", "PROTOCOL_ERROR", "INTERNAL_ERROR", "FLOW_CONTROL_ERROR", "SETTINGS_TIMEOUT", "STREAM_CLOSED", "FRAME_SIZE_ERROR",
             "REFUSED_STREAM", "CANCEL", "COMPRESSION_ERROR", "CONNECT_ERROR", "ENHANCE_YOUR_CALM", "INADEQUATE_SECURITY", "HTTP_1_1_REQUIRED")
H2_DEFAULT_WINDOW = 65_535
H2_LOW_WINDOW = 1_024  # with less than this left, a sender waits for the peer's WINDOW_UPDATE
H2_STALL_MIN_S = 0.001
SETTINGS_INITIAL_WINDOW_SIZE = 4
CLIENT_IP_HEADERS = "x-forwarded-for,x-real-ip,true-client-ip,x-client-ip,client-ip,forwarded"
FORWARDED_FOR = re.compile(r'(?:^|;)\s*for="?([^";]+)', re.I)
HEALTH_PATHS = ("/health", "/healthz", "/healthcheck", "/health-check", "/ready", "/readyz", "/livez", "/ping", "/status", "/actuator/health", "/q/health")
HEALTH_AGENT = re.compile(r"monitor|kube-probe|health.?check|NetScaler|ELB-HealthChecker|GoogleHC|Consul Health|Envoy/HC", re.I)
PREFIXED_HEALTH = re.compile(r"health|ready|live")


def many(p, key):
    v = p.get(key, "")
    return v.split(AGG) if v else []


def first(p, key):
    v = p.get(key, "")
    return v.split(AGG, 1)[0] if v else None


def last(p, key):
    """The innermost value. A tunnelled packet lists its outer header first."""
    v = p.get(key, "")
    return v.rsplit(AGG, 1)[-1] if v else None


def to_int(v):
    try:
        return int(v, 0) if v not in (None, "") else None
    except ValueError:
        return None


def to_float(v):
    try:
        return float(v) if v not in (None, "") else None
    except ValueError:
        return None


def clean_line(line):
    return line.removesuffix("\\r\\n").strip()  # tshark prints CRLF as literal text


def header(block, name):
    """Find one header in tshark's http.request.line / http.response.line list."""
    prefix = name.lower() + ":"
    for line in block:
        if line.lower().startswith(prefix):
            return clean_line(line[len(prefix):])
    return None


def nth_header(block, name, i):
    """tshark lists the lines of pipelined requests as one block, so the Nth request owns the Nth copy of a header."""
    prefix = name.lower() + ":"
    found = [clean_line(x[len(prefix):]) for x in block if x.lower().startswith(prefix)]
    return found[i] if i < len(found) else None


def request_id(get):
    """The ID that follows a request through proxies. A W3C trace ID stays the same when a proxy starts a new span."""
    named = get(app_settings.get("PCAP_ANALYZER_REQUEST_ID_HEADER", "x-request-id").lower())
    if named:
        return named
    m = TRACEPARENT.fullmatch((get("traceparent") or "").strip().lower())
    return m[1] if m else None


def h2_error(code):
    """The name of an HTTP/2 error code, or its number in hex."""
    if code is None:
        return None
    return H2_ERRORS[code] if 0 <= code < len(H2_ERRORS) else f"0x{code:x}"


def client_ip_headers():
    """Headers a proxy writes the original client into, in the order they are tried. PCAP_ANALYZER_CLIENT_IP_HEADER sets them, comma separated."""
    names = app_settings.get("PCAP_ANALYZER_CLIENT_IP_HEADER", "").strip() or CLIENT_IP_HEADERS
    return [n for n in names.lower().replace(" ", "").split(",") if n]


def client_address(name, value):
    """The original client in a header value: the first address of a list, and the for= part of a Forwarded header."""
    if value is None:
        return None
    v = value.split(",")[0].strip()
    if name == "forwarded":
        m = FORWARDED_FOR.search(v)
        v = m[1] if m else ""
    return None if not v or v.lower() == "unknown" else v


def original_client(get):
    """(address, header) from the first configured header that names a client, or (None, None)."""
    for name in client_ip_headers():
        ip = client_address(name, get(name))
        if ip:
            return ip, name
    return None, None


def health_paths():
    """Paths of load balancer and Kubernetes health checks. PCAP_ANALYZER_HEALTH_PATHS adds paths, comma separated."""
    more = app_settings.get("PCAP_ANALYZER_HEALTH_PATHS", "")
    return HEALTH_PATHS + tuple(p.strip().lower() for p in more.split(",") if p.strip())


def health_check(uri, user_agent):
    """True for a request a load balancer or Kubernetes sends to see whether the service is up."""
    if user_agent and HEALTH_AGENT.search(user_agent):
        return True
    if not uri:
        return False
    path = uri.split("?", 1)[0].lower()
    if len(path) > 1 and path.endswith("/"):
        path = path[:-1]
    # A service prefix is fine for health and readiness paths, as in /orders/healthz; /ping and /status only on their own
    return any(path == h or path.endswith(h) and PREFIXED_HEALTH.search(h) for h in health_paths())


def envoy_upstream(value):
    """x-envoy-upstream-service-time: the milliseconds an Envoy based gateway waited for its upstream, in seconds."""
    ms = to_float((value or "").strip())
    return ms / 1000 if ms is not None and ms >= 0 else None


def masked_headers(pairs):
    return "\n".join(f"{k}: {privacy.mask_header(k, v)}" for k, v in pairs)


def line_pairs(block):
    pairs = []
    for line in block:
        name, _, value = clean_line(line).partition(":")
        pairs.append((name, value.strip()))
    return pairs


def preview(raw):
    """First part of a body as text; tshark gives hex, and binary data is left out rather than shown as noise."""
    if not raw:
        return None
    try:
        data = bytes.fromhex(raw.replace(":", "")[:BODY_PREVIEW * 2])
    except ValueError:
        return None
    text = data.decode("utf-8", "replace")
    bad = sum(1 for c in text if c == "\ufffd" or (ord(c) < 32 and c not in "\r\n\t"))
    return None if bad > len(text) * 0.05 else privacy.mask_body(text)


@dataclass(slots=True)
class Packet:
    frame: int
    t: float
    size: int
    src: str
    payload: int
    flags: int
    tls_alert_only: bool
    retrans: bool
    win: int = 0
    seq: int = 0
    spurious: bool = False


@dataclass
class Stream:
    sid: int
    a: tuple
    b: tuple
    packets: list = field(default_factory=list)
    client: tuple | None = None
    syn: Packet | None = None
    synack: Packet | None = None
    hs_ack: Packet | None = None
    rtt_srv: list = field(default_factory=list)
    rtt_cli: list = field(default_factory=list)
    mss: list = field(default_factory=list)
    requests: list = field(default_factory=list)
    responses: list = field(default_factory=list)
    h2: dict = field(default_factory=dict)
    sni: str | None = None
    tls_version: str | None = None
    tls_seen: bool = False
    tls_start: Packet | None = None
    tls_end: Packet | None = None
    tls_cipher: str | None = None
    tls_alpn: str | None = None
    tls_alert: str | None = None
    tls_hello: bool = False
    tls_server_hello: bool = False
    tls_certificate: bool = False
    tls_cert_expires: str | None = None
    tls_data: dict = field(default_factory=dict)  # encrypted records each side sent
    pending_rtt: list = field(default_factory=list)
    rst_code: int = None
    wscale: int | None = None
    sack: bool = False
    zero_windows: list = field(default_factory=list)
    offload: bool = False
    seen: dict = field(default_factory=dict)
    parts: dict = field(default_factory=dict)
    wholes: dict = field(default_factory=dict)
    part_size: dict = field(default_factory=dict)
    no_rtt: set = field(default_factory=set)
    resp_end: int = 0
    req_end: int = 0
    isn: tuple = (None, None)  # raw sequence numbers of SYN and SYN-ACK, which NAT leaves alone
    last_syn: float = 0.0
    tls_ccs: Packet | None = None  # the client's ChangeCipherSpec: unencrypted, and sent with its Finished
    challenged: bool = False  # the server answered a SYN with a plain ACK
    tls_cert_requested: bool = False  # the server sent CertificateRequest: mutual TLS
    tls_chain: int = 0  # certificates the server sent
    tls_client_certs: int | None = None
    tls_client_name: str | None = None
    proxy_version: str | None = None  # a PROXY protocol header before the data names the client the proxy took the connection from
    proxy_client: str | None = None
    proxy_server: str | None = None
    ns_pcb: int | None = None  # a NetScaler trace names the connection's PCB and the PCB of the other leg of the proxy
    ns_linked_pcb: int | None = None
    ns_rtt: int | None = None
    # HTTP/2 flow control: what each side may still send on the connection and on each stream, as its peer allowed
    h2_conn_window: dict = field(default_factory=dict)  # sender: bytes
    h2_initial_window: dict = field(default_factory=dict)  # sender: per stream window its peer's SETTINGS gave it
    h2_stream_window: dict = field(default_factory=dict)  # (sender, stream): bytes
    h2_blocked: dict = field(default_factory=dict)  # (sender, stream or 0): when its window ran out
    h2_stalls: list = field(default_factory=list)  # (start, end) of each flow control wait


def nat_views(views, order):
    """Connections seen a second time after NAT, as tcpdump -i any on a node sees a Service address and then the pod.
    views holds (number, SYN time, raw sequence numbers) of each connection, and order sorts those that started together.
    Returns the numbers of the later views; the view seen first stays."""
    first, later = {}, set()
    for sid, t, isn in sorted(views, key=lambda v: (v[1] or 0, order(v[0]))):
        if t is None or None in isn:
            continue
        kept = first.setdefault(isn, (sid, t))
        if kept[0] != sid and t - kept[1] <= SAME_ID_S:
            later.add(sid)
    return later


class Builder:
    def __init__(self):
        self.streams = {}
        self.events = []
        self.dns = {}
        self.dns_rows = []
        self.dns_asks = []  # every query sent, also those never answered
        self.total = self.tcp = self.bytes = self.truncated = self.fragments = self.frag_needed = 0
        self.copies = self.tunnelled = self.nat_views = 0
        self.t_first = self.t_last = None
        self.quic = Quic()
        self.packet_issues = []  # (frame, time, kind, detail, source, destination) of problems Wireshark's expert info would show

    def issue(self, p, t, kind, detail=None):
        if len(self.packet_issues) < MAX_PACKET_ISSUES:
            src = last(p, "ip.src") or last(p, "ipv6.src")
            dst = last(p, "ip.dst") or last(p, "ipv6.dst")
            self.packet_issues.append((to_int(p.get("frame.number")), t, kind, detail, src, dst))

    def _packet_issues(self, p, t):
        """Problems seen on one packet that are not about a request: bad TCP flags, congestion marks, DNS errors, ICMP errors and malformed packets."""
        if p.get("_ws.malformed"):
            self.issue(p, t, "malformed")
        rcode = to_int(first(p, "dns.flags.rcode"))
        if rcode and first(p, "dns.flags.response") in ("1", "True") and not p.get("icmp.type"):
            self.issue(p, t, "dns_error", DNS_RCODES.get(rcode, str(rcode)))
        if first(p, "icmp.type") == "3":
            code = to_int(first(p, "icmp.code"))
            self.issue(p, t, "icmp_unreachable", ICMP_UNREACHABLE.get(code, str(code)))
        elif first(p, "icmpv6.type") == "1":
            code = to_int(first(p, "icmpv6.code"))
            self.issue(p, t, "icmp_unreachable", ICMP6_UNREACHABLE.get(code, str(code)))
        if p.get("tcp.stream") and not p.get("icmp.type") and not p.get("icmpv6.type"):
            flags = to_int(p.get("tcp.flags")) or 0
            if flags & SYN and flags & (FIN | RST) or not flags & (SYN | FIN | RST | ACK) or flags & FIN and not flags & ACK:
                names = [n for bit, n in ((SYN, "SYN"), (ACK, "ACK"), (0x08, "PSH"), (FIN, "FIN"), (RST, "RST"), (0x20, "URG")) if flags & bit]
                self.issue(p, t, "tcp_flags_invalid", ", ".join(names) or "none")
            elif flags & ECE and not flags & SYN or flags & CWR and not flags & SYN:
                self.issue(p, t, "ecn_congestion", "CWR" if flags & CWR else "ECE")
            if p.get("tcp.analysis.reused_ports"):
                self.issue(p, t, "port_reused", f"{p.get('tcp.srcport')}->{p.get('tcp.dstport')}")
            if p.get("tcp.options.sack_le"):
                self.issue(p, t, "sack_blocks", str(len(many(p, "tcp.options.sack_le"))))

    def add(self, p):
        self.total += 1
        size = to_int(p["frame.len"]) or 0
        self.bytes += size
        cap = to_int(p["frame.cap_len"])
        if cap is not None and cap < size:
            self.truncated += 1
        if first(p, "ip.flags.mf") in ("1", "True"):
            self.fragments += 1
        if first(p, "icmp.type") == "3" and first(p, "icmp.code") == "4":
            self.frag_needed += 1
        t = to_float(p.get("frame.time_epoch"))
        if t is None:  # tshark opened something that is not a network capture, such as a JSON file
            return
        self.t_first = t if self.t_first is None else min(self.t_first, t)
        self.t_last = t if self.t_last is None else max(self.t_last, t)
        self._packet_issues(p, t)
        if p.get("quic.connection.number"):
            self.quic.add(p, t)
        if p.get("dns.time"):
            self.dns_rows.append((first(p, "dns.qry.name"), to_float(p["dns.time"]), to_int(p["frame.number"]), t))
        elif first(p, "dns.flags.response") in ("0", "False") and not p.get("icmp.type"):
            self.dns_asks.append((first(p, "dns.qry.name"), t))
        sid = to_int(p.get("tcp.stream"))
        if sid is None or p.get("icmp.type"):  # an ICMP error quotes the TCP header of another packet
            return
        self.tcp += 1
        frame = int(p["frame.number"])
        src_ip = last(p, "ip.src") or last(p, "ipv6.src")
        dst_ip = last(p, "ip.dst") or last(p, "ipv6.dst")
        if AGG in p.get("ip.src", "") + p.get("ipv6.src", ""):
            self.tunnelled += 1
        src = (src_ip, int(p["tcp.srcport"]))
        dst = (dst_ip, int(p["tcp.dstport"]))
        s = self.streams.get(sid)
        if s is None:
            s = self.streams[sid] = Stream(sid, src, dst)
        flags = to_int(p["tcp.flags"]) or 0
        payload = to_int(p["tcp.len"]) or 0
        self._netscaler(p, s)
        if self._is_copy(p, s, t, src, flags, payload):
            self.copies += 1
            s.no_rtt.add(frame)
            return
        ctypes = [to_int(x) for x in many(p, "tls.record.content_type")]
        retrans = bool(p.get("tcp.analysis.retransmission") or p.get("tcp.analysis.fast_retransmission"))
        win = to_int(p.get("tcp.window_size")) or 0
        seq = to_int(p.get("tcp.seq")) or 0
        pk = Packet(frame, t, size, src, payload, flags, bool(ctypes) and all(c == TLS_ALERT for c in ctypes), retrans, win, seq,
                    bool(p.get("tcp.analysis.spurious_retransmission")))
        s.packets.append(pk)
        if retrans:
            s.no_rtt.add(frame)
        if flags & RST and s.rst_code is None:
            s.rst_code = to_int(p.get("tcp.window_size_value")) or 0  # NetScaler writes its reset reason here
        for e in EVENTS:
            if p.get(f"tcp.analysis.{e}"):
                self.events.append((sid, frame, t, f"{src[0]}:{src[1]}", e))
        if p.get("tcp.analysis.zero_window"):
            s.zero_windows.append(pk)
        if flags & SYN and not flags & ACK:
            s.syn = s.syn or pk
            s.last_syn = t
            s.client = src
            s.isn = (s.isn[0] or to_int(p.get("tcp.seq_raw")), s.isn[1])
        elif flags & SYN and flags & ACK:
            s.synack = s.synack or pk
            s.client = s.client or dst
            s.isn = (s.isn[0], s.isn[1] or to_int(p.get("tcp.seq_raw")))
        elif s.synack and not s.hs_ack and flags & ACK and src == s.client:
            s.hs_ack = pk
        elif s.syn and not s.synack and src != s.client and flags & ACK and not flags & (RST | FIN) and not payload:
            s.challenged = True  # RFC 5961: the server still holds an older connection on these ports
        mss = to_int(p.get("tcp.options.mss_val"))
        if mss:
            s.mss.append(mss)
        if s.mss and payload > max(s.mss) and not s.tls_seen:
            s.offload = True
        shift = to_int(first(p, "tcp.options.wscale.shift"))
        if shift is not None:
            s.wscale = shift if s.wscale is None else min(s.wscale, shift)
        s.sack = s.sack or bool(p.get("tcp.options.sack_perm"))
        rtt = to_float(p.get("tcp.analysis.ack_rtt"))
        if rtt is not None and to_int(p.get("tcp.analysis.acks_frame")) not in s.no_rtt:  # Karn: an ACK of a sent-twice segment times neither
            s.pending_rtt.append((src, rtt))
        self._proxy(p, s)
        self._tls(p, s, pk, src, ctypes)
        self._http1(p, s, pk, src, dst)
        self._http2(p, s, pk, src, dst)

    @staticmethod
    def _netscaler(p, s):
        """A NetScaler trace names the connection's PCB, the PCB of the other side of the proxy, and the NetScaler's own round trip in ms."""
        if s.ns_pcb is None:
            s.ns_pcb = to_int(first(p, "nstrace.pdevno")) or None
        if s.ns_linked_pcb is None:
            s.ns_linked_pcb = to_int(first(p, "nstrace.l_pdevno")) or None
        rtt = to_int(first(p, "nstrace.tcpdbg.rtrtt") or first(p, "nstrace.rtt"))
        if rtt and rtt > 0:
            s.ns_rtt = rtt

    @staticmethod
    def _proxy(p, s):
        """A PROXY protocol header, as a NetScaler or a load balancer puts in front of the data, names the client the proxy took the connection from."""
        version = first(p, "proxy.version") or ("1" if p.get("proxy.v1.magic") else None)
        if version is None or s.proxy_version is not None:
            return
        s.proxy_version = f"v{version}"

        def endpoint(side):
            ip = first(p, f"proxy.{side}.ipv4") or first(p, f"proxy.{side}.ipv6")
            port = first(p, f"proxy.{side}port")
            if ip is None:
                return None
            return (f"[{ip}]" if ":" in ip else ip) + (f":{port}" if port else "")
        s.proxy_client, s.proxy_server = endpoint("src"), endpoint("dst")

    @staticmethod
    def _is_copy(p, s, t, src, flags, payload):
        """True for a second view of a packet already seen. A real retransmission has a new IP ID or comes much later."""
        ip_id = last(p, "ip.id")
        key = (src, p.get("tcp.seq"), p.get("tcp.ack"), flags, payload, ip_id)
        before = s.seen.get(key)
        s.seen[key] = t
        window = SAME_ID_S if to_int(ip_id) else SYN_COPY_S if flags & SYN else NO_ID_S
        if before is not None and t - before <= window:
            return not (flags & SYN and flags & ACK and s.last_syn > before)  # a SYN sent again since gets its own answer
        return Builder._is_resegmented(p, s, t, src, payload, ip_id)

    @staticmethod
    def _is_resegmented(p, s, t, src, payload, ip_id):
        """The same bytes cut differently: GSO keeps one big frame on one interface and splits it on the next, GRO joins them again.
        Part k of a frame takes its IP ID plus k and starts k part sizes into it. A resend takes an IP ID after all the parts,
        so a full part never fits, but a short last part can by chance: it counts only once a full part showed the size.
        This needs no MSS, since a connection that started before the capture has none."""
        ident, seq = to_int(ip_id), to_int(p.get("tcp.seq"))
        if not payload or not ident or seq is None:
            return False
        first = s.parts.get((src, ident))
        if first is not None and first[0] == seq and first[1] != payload and t - first[2] <= SAME_ID_S:
            s.part_size[src] = min(first[1], payload)
            return True
        for start, size, id0, t0 in s.wholes.get(src, ()):
            k, off = (ident - id0) % 65536, seq - start
            if not (0 < k <= MAX_PARTS and 0 < off and off % k == 0 and seq + payload <= start + size and t - t0 <= SAME_ID_S):
                continue
            part = off // k
            if payload == part:
                s.part_size[src] = part
                return True
            if payload < part and seq + payload == start + size and s.part_size.get(src) == part:
                return True
        s.parts[(src, ident)] = (seq, payload, t)
        s.wholes.setdefault(src, deque(maxlen=RECENT_WHOLES)).append((seq, payload, ident, t))
        return False

    def _tls(self, p, s, pk, src, ctypes):
        opaque = many(p, "tls.record.opaque_type")  # TLS 1.3 hides the real record type, and tshark gives none until it decrypts
        if opaque or TLS_DATA in ctypes:
            s.tls_data[src] = s.tls_data.get(src, 0) + (len(opaque) or ctypes.count(TLS_DATA))
        if not ctypes and not opaque:
            return
        s.tls_seen = True
        if s.tls_start is None:
            s.tls_start = pk
        hs = [to_int(x) for x in many(p, "tls.handshake.type")]
        s.sni = s.sni or first(p, "tls.handshake.extensions_server_name")
        if 2 in hs:
            v = many(p, "tls.handshake.extensions.supported_version")
            s.tls_version = {"0x0304": "TLS 1.3", "0x0303": "TLS 1.2", "0x0302": "TLS 1.1", "0x0301": "TLS 1.0"}.get(
                v[-1] if v else "0x0303", "unknown")
        if 20 in hs and s.client == src:
            s.tls_end = pk
        if TLS_CCS in ctypes and s.client == src and s.tls_ccs is None and s.tls_server_hello:
            s.tls_ccs = pk
        s.tls_hello = s.tls_hello or 1 in hs
        s.tls_certificate = s.tls_certificate or 11 in hs
        if 2 in hs:
            s.tls_server_hello = True
            code = to_int(last(p, "tls.handshake.ciphersuite"))
            s.tls_cipher = CIPHERS.get(code, f"0x{code:04X}") if code is not None else None
            s.tls_alpn = first(p, "tls.handshake.extensions_alpn_str")
        alert = to_int(first(p, "tls.alert_message.desc"))
        if alert not in (None, 0) and s.tls_alert is None:
            s.tls_alert = ALERTS.get(alert, str(alert))
        from_client = src == s.client
        if 13 in hs and not from_client:
            s.tls_cert_requested = True
        if 11 in hs:
            certs = len(many(p, "tls.handshake.certificate_length"))
            if from_client:
                s.tls_client_certs, s.tls_client_name = certs, first(p, "x509ce.dNSName")
                if s.tls_cert_requested and not certs:
                    self.issue(p, pk.t, "tls_no_client_cert", s.sni or f"stream {s.sid}")
            elif not s.tls_chain:
                s.tls_chain = certs
                # notBefore and notAfter of each certificate in turn: the chain expires with its first certificate to expire
                ends = many(p, "x509af.utcTime")[1::2]
                if ends:
                    s.tls_cert_expires = min(ends)

    def _http1(self, p, s, pk, src, dst):
        segs = sorted({int(x) for k in ("tcp.segment", "tls.segment") for x in many(p, k)})
        methods = many(p, "http.request.method")
        if methods and pk.seq < s.req_end:  # inside the body of the request before it, or a resend of one already read
            methods = []
        if methods:
            uris, hosts, versions = many(p, "http.request.uri"), many(p, "http.host"), many(p, "http.request.version")
            lines = many(p, "http.request.line")
            bodies = many(p, "http.file_data")
            s.client = s.client or src
            for i, m in enumerate(methods):
                get = lambda name, i=i: nth_header(lines, name, i)  # noqa: E731
                client_ip, client_ip_from = original_client(get)
                s.requests.append(dict(
                    frame=pk.frame, start_frame=min(segs + [pk.frame]), method=m,
                    uri=uris[i] if i < len(uris) else None, host=hosts[i] if i < len(hosts) else None,
                    version=versions[i] if i < len(versions) else "HTTP/1.1",
                    xff=first(p, "http.x_forwarded_for"), request_id=request_id(get), client_ip=client_ip, client_ip_from=client_ip_from,
                    user_agent=get("user-agent"),
                    content_length=to_int(first(p, "http.content_length")), headers=masked_headers(line_pairs(lines)),
                    body=preview(bodies[0]) if bodies else None))
            s.req_end = pk.seq + pk.payload
            clen = to_int(first(p, "http.content_length"))
            if len(methods) == 1 and clen:
                s.req_end = max(s.req_end, pk.seq + len(f"{methods[0]} {uris[0]} {versions[0]}") + 2 + sum(len(clean_line(x)) + 2 for x in lines) + 2 + clen)
        codes = many(p, "http.response.code")
        if codes and pk.seq < s.resp_end:  # the same for a response
            codes = []
        if codes:
            s.client = s.client or dst
            phrases = many(p, "http.response.phrase")
            lines = many(p, "http.response.line")
            lengths = many(p, "http.content_length")
            bodies = many(p, "http.file_data")
            versions = many(p, "http.response.version")
            for i, c in enumerate(codes):
                head = f"{versions[i] if i < len(versions) else 'HTTP/1.1'} {c} {phrases[i] if i < len(phrases) else ''}"
                head_len = len(head) + 2 + sum(len(clean_line(x)) + 2 for x in lines) + 2
                s.responses.append(dict(
                    frame=pk.frame, start_frame=min(segs + [pk.frame]), status=int(c),
                    phrase=phrases[i] if i < len(phrases) else None,
                    content_length=to_int(lengths[i]) if i < len(lengths) else None,
                    content_type=first(p, "http.content_type"), encoding=first(p, "http.content_encoding"),
                    transfer=first(p, "http.transfer_encoding"), server_timing=header(lines, "server-timing"),
                    response_time=header(lines, "x-response-time"), upstream_time=envoy_upstream(header(lines, "x-envoy-upstream-service-time")),
                    headers=masked_headers(line_pairs(lines)),
                    websocket=(header(lines, "upgrade") or "").lower() == "websocket",
                    head_len=head_len, body=preview(bodies[0]) if bodies else None))
            s.resp_end = pk.seq + pk.payload
            answered = sum(1 for r in s.responses if r["status"] >= 200) - 1
            method = s.requests[answered]["method"] if 0 <= answered < len(s.requests) else None
            clen = to_int(lengths[0]) if lengths else None
            if len(codes) == 1 and clen and int(codes[0]) >= 200 and int(codes[0]) not in NO_BODY_STATUS and method not in NO_BODY_METHODS:
                s.resp_end = max(s.resp_end, pk.seq + head_len + clen)

    def _http2(self, p, s, pk, src, dst):
        types = many(p, "http2.type")
        if not types:
            return
        ids, flags, lengths = many(p, "http2.streamid"), many(p, "http2.flags"), many(p, "http2.length")
        self._h2_control(p, s, pk, src, dst, types, ids, lengths)
        counts = [int(x) for x in many(p, "http2.header.count")]
        names, values = many(p, "http2.header.name"), many(p, "http2.header.value")
        hpos = cpos = 0
        for i, ty in enumerate(types):
            sid2 = int(ids[i]) if i < len(ids) else 0
            fl = int(flags[i], 16) if i < len(flags) else 0
            ln = int(lengths[i]) if i < len(lengths) else 0
            hdrs = {}
            if ty == "1":
                n = counts[cpos] if cpos < len(counts) else 0
                cpos += 1
                hdrs = dict(zip(names[hpos:hpos + n], values[hpos:hpos + n]))
                hpos += n
            if sid2 == 0 or ty not in ("0", "1"):
                continue
            if ":method" in hdrs:
                s.client = s.client or src
            elif ":status" in hdrs:
                s.client = s.client or dst
            st = s.h2.setdefault(sid2, dict(req=None, resp=None, c_end=None, s_end=None, c_data=0, s_data=0, last_s=None, grpc=None, grpc_message=None))
            if "grpc-status" in hdrs:  # sent in the trailers, after the response headers
                st["grpc"], st["grpc_message"] = to_int(hdrs["grpc-status"]), hdrs.get("grpc-message")
            is_client = src == s.client
            if ":method" in hdrs:
                st["req"] = dict(hdrs, frame=pk.frame, t=pk.t)
            if ":status" in hdrs and not hdrs[":status"].startswith("1"):
                st["resp"] = dict(hdrs, frame=pk.frame, t=pk.t)
            if ty == "0":
                st["c_data" if is_client else "s_data"] += ln
            if is_client:
                st["last_c"] = pk
            else:
                st["last_s"] = pk
            if fl & 1:
                st["c_end" if is_client else "s_end"] = pk


    def _h2_control(self, p, s, pk, src, dst, types, ids, lengths):
        """Resets and shutdowns become issues, and flow control windows are followed from SETTINGS, DATA and WINDOW_UPDATE
        to find a sender that ran out and waited for its peer to open the window again."""
        rst, goaway = iter(many(p, "http2.rst_stream.error")), iter(many(p, "http2.goaway.error"))
        increments = iter(many(p, "http2.window_update.window_size_increment"))
        windows = iter(many(p, "http2.settings.initial_window_size"))
        for setting in many(p, "http2.settings.id"):
            if to_int(setting) == SETTINGS_INITIAL_WINDOW_SIZE:
                v = to_int(next(windows, None))
                if v is not None:
                    s.h2_initial_window[dst] = v  # what the sender of SETTINGS lets the other side send on each stream
        for i, ty in enumerate(types):
            sid2 = (to_int(ids[i]) if i < len(ids) else 0) or 0
            if ty == "3":
                code = next(rst, None)
                if code is not None:
                    self.issue(p, pk.t, "h2_reset", f"stream {sid2}: {h2_error(to_int(code))}")
            elif ty == "7":
                code = next(goaway, None)
                if code is not None:
                    self.issue(p, pk.t, "h2_goaway", h2_error(to_int(code)))
            elif ty == "8":
                add = to_int(next(increments, None))
                if add is None:
                    continue
                key = (dst, sid2)  # the peer of this frame's sender may send more now
                if sid2 == 0:
                    s.h2_conn_window[dst] = s.h2_conn_window.get(dst, H2_DEFAULT_WINDOW) + add
                else:
                    s.h2_stream_window[key] = s.h2_stream_window.get(key, s.h2_initial_window.get(dst, H2_DEFAULT_WINDOW)) + add
                since = s.h2_blocked.pop(key, None)
                if since is not None and pk.t - since >= H2_STALL_MIN_S:
                    s.h2_stalls.append((since, pk.t))
                    self.issue(p, pk.t, "h2_flow_stall", f"{'connection' if sid2 == 0 else f'stream {sid2}'}: {round((pk.t - since) * 1000)} ms")
            elif ty == "0" and sid2:
                ln = to_int(lengths[i]) if i < len(lengths) else None
                if not ln:
                    continue
                conn = s.h2_conn_window[src] = s.h2_conn_window.get(src, H2_DEFAULT_WINDOW) - ln
                key = (src, sid2)
                stream = s.h2_stream_window[key] = s.h2_stream_window.get(key, s.h2_initial_window.get(src, H2_DEFAULT_WINDOW)) - ln
                if conn < H2_LOW_WINDOW:
                    s.h2_blocked.setdefault((src, 0), pk.t)
                if stream < H2_LOW_WINDOW:
                    s.h2_blocked.setdefault(key, pk.t)


def pick_rtt(handshake, samples):
    vals = [v for v in [handshake] + samples if v is not None and v >= 0]
    return min(vals) if vals else None


def capture_point(rtt_srv, rtt_cli):
    if rtt_srv is None or rtt_cli is None or max(rtt_srv, rtt_cli) < RTT_INDISTINCT:
        return "unknown"
    if rtt_cli <= 0.25 * rtt_srv:
        return "near_client"
    if rtt_srv <= 0.25 * rtt_cli:
        return "near_server"
    return "middle"


def finish_stream(s, slow_s=causes.SLOW_S):
    """Return (connection row, transaction rows) for one stream."""
    client = s.client or min(s.a, s.b, key=lambda e: -e[1])
    server = s.b if client == s.a else s.a
    for src, rtt in s.pending_rtt:
        (s.rtt_cli if src == client else s.rtt_srv).append(rtt)
    hs_srv = s.synack.t - s.syn.t if s.syn and s.synack else None
    hs_cli = s.hs_ack.t - s.synack.t if s.synack and s.hs_ack else None
    rtt_srv, rtt_cli = pick_rtt(hs_srv, s.rtt_srv), pick_rtt(hs_cli, s.rtt_cli)
    connect = hs_srv + hs_cli if hs_srv is not None and hs_cli is not None else None
    end = s.tls_end or s.tls_ccs  # without a key the Finished is unreadable, but the ChangeCipherSpec sent with it is not
    tls_time = end.t - s.tls_start.t if s.tls_start and end else None
    closer = next((p for p in s.packets if p.flags & RST), None) or next((p for p in s.packets if p.flags & FIN), None)
    txns = _h1_transactions(s, client, rtt_srv) + _h2_transactions(s, client, rtt_srv)
    txns.sort(key=lambda x: x["req_start"])
    for i, x in enumerate(txns):
        x["seq_on_conn"] = i + 1
        x["new_conn"] = i == 0 and s.syn is not None
        x["connect_time"] = connect if x["new_conn"] else None
        x["tls_time"] = tls_time if x["new_conn"] else None
    kind = "HTTP/2" if s.h2 else "HTTP" if s.requests or s.responses else "TCP"
    websocket = any(r.get("websocket") and r["status"] == SWITCHING_PROTOCOLS for r in s.responses)
    if s.tls_seen:
        kind = "HTTPS/2" if s.h2 else "HTTPS" if txns else "TLS"
    if websocket:
        kind = "WebSocket"
    pay_c = sum(p.payload for p in s.packets if p.src == client)
    pay_s = sum(p.payload for p in s.packets if p.src != client)
    conn = dict(
        stream=s.sid, client_ip=client[0], client_port=client[1], server_ip=server[0], server_port=server[1],
        kind=kind, first_frame=s.packets[0].frame, start_time=s.packets[0].t, end_time=s.packets[-1].t,
        duration=s.packets[-1].t - s.packets[0].t, packets=len(s.packets), bytes=sum(p.size for p in s.packets),
        payload_client=pay_c, payload_server=pay_s,
        handshake_seen=s.syn is not None and s.synack is not None, connect_time=connect,
        rtt_server=rtt_srv, rtt_client=rtt_cli, capture_point=capture_point(rtt_srv, rtt_cli), mss=min(s.mss) if s.mss else None,
        tls_version=s.tls_version, sni=s.sni, tls_time=tls_time,
        close_type="RST" if closer and closer.flags & RST else "FIN" if closer else None,
        closed_by=None if not closer else "client" if closer.src == client else "server", rst_code=s.rst_code or None,
        transactions=len(txns), sack=s.sack, wscale=s.wscale, min_window=min((p.win for p in s.packets if not p.flags & SYN), default=None),
        retransmissions=sum(1 for p in s.packets if p.retrans), zero_windows=len(s.zero_windows),
        byte_ratio_db=_ratio_db(pay_c, pay_s), offload=s.offload, one_way=len({p.src for p in s.packets}) == 1,
        tls_cipher=s.tls_cipher, tls_alpn=s.tls_alpn, tls_alert=s.tls_alert, tls_no_answer=s.tls_hello and not s.tls_server_hello,
        tls_resumed=s.tls_server_hello and not s.tls_certificate if s.tls_version != "TLS 1.3" else None, tls_cert_expires=s.tls_cert_expires,
        tls_unread=_tls_unread(s, client), syn_seen=s.syn is not None, challenge_ack=s.challenged and s.synack is None,
        tls_chain=s.tls_chain or None, tls_client_cert_requested=s.tls_cert_requested, tls_client_certs=s.tls_client_certs, tls_client_name=s.tls_client_name,
        proxy_version=s.proxy_version, proxy_client=s.proxy_client, proxy_server=s.proxy_server,
        ns_pcb=s.ns_pcb, ns_linked_pcb=s.ns_linked_pcb, ns_rtt_ms=s.ns_rtt)
    _enrich(s, client, txns, conn, slow_s)
    return conn, txns


def _tls_unread(s, client):
    """The client sent encrypted data that the key did not open. A readable Finished shows the key worked, and a handshake
    cut by the end of the capture, or one that sent nothing after it, has nothing to open. In TLS 1.3 the Finished is encrypted too."""
    if not s.tls_hello or s.tls_end is not None:
        return False
    return s.tls_data.get(client, 0) >= (2 if s.tls_version == "TLS 1.3" else 1)


def _ratio_db(a, b):
    """How one-sided a connection is, in dB. 3 dB is about double, capped at 100."""
    if not a or not b:
        return 100.0 if a or b else 0.0
    return round(min(100.0, 10 * math.log10(max(a, b) / min(a, b))), 1)


def _stalls(s, lo, hi):
    """Retransmission and zero window waiting inside a frame range."""
    last_seen = {}
    retrans_n, retrans_t = 0, 0.0
    for p in s.packets:
        if p.frame > hi:
            break
        if p.payload:
            if lo <= p.frame and p.retrans and p.src in last_seen:
                retrans_n += 1
                retrans_t += p.t - last_seen[p.src]
            last_seen[p.src] = p.t
    zero_t = 0.0
    for z in s.zero_windows:
        if lo <= z.frame <= hi:
            after = next((p for p in s.packets if p.frame > z.frame and p.src == z.src and p.win > 0), None)
            if after:
                zero_t += after.t - z.t
    return retrans_n, retrans_t, zero_t


def _delayed_ack(s, sender, lo, hi):
    """Time a sender sat idle until a late bare ACK released its next segment."""
    pk = [p for p in s.packets if lo <= p.frame <= hi]
    total = 0.0
    prev = None
    for p in pk:
        if p.src != sender or not p.payload:
            continue
        if prev is not None:
            acks = [a for a in pk if prev.frame < a.frame < p.frame and a.src != sender and not a.payload and a.flags & ACK]
            if acks and DELAYED_ACK_MIN <= acks[-1].t - prev.t <= DELAYED_ACK_MAX and p.t - acks[-1].t <= SEND_AFTER_ACK:
                total += p.t - prev.t
        prev = p
    return total


def _enrich(s, client, txns, conn, slow_s):
    server = next((e for e in (s.a, s.b) if e != client), None)
    for i, t in enumerate(txns):
        lo = t["req_frame"]
        hi = t["last_frame"] or t["req_frame"]
        n, retrans, zero = _stalls(s, lo, hi)
        delayed_req = _delayed_ack(s, client, lo, t["resp_frame"] or hi)
        delayed_resp = _delayed_ack(s, server, t["resp_frame"], hi) if t["resp_frame"] else 0.0
        t.update(retrans_count=n, retrans_time=retrans, zero_window_time=zero, delayed_ack_time=delayed_req + delayed_resp,
                 queue_time=0.0, network=conn["rtt_server"] if t["answered"] else 0.0)
        prev = txns[i - 1] if i else None
        if prev and t["h2_stream"] is None and prev["resp_end"] and prev["resp_end"] > t["req_end"] and t["answered"]:
            t["queue_time"] = prev["resp_end"] - t["req_end"]
        if t["wait"] is not None and t["network"] is not None:
            svc = t["wait"] - t["network"] - t["queue_time"]
            t["service"] = svc if svc >= 0 else None
        if t["queue_time"] and t["service"] is None:
            t["service"] = 0.0
        flow = 0.0
        if t["resp_start"] is not None and t["resp_end"] is not None:  # HTTP/2 flow control waits while the response was sent
            flow = sum(max(0.0, min(end, t["resp_end"]) - max(start, t["resp_start"])) for start, end in s.h2_stalls)
            flow = min(flow, max(_or0(t["transfer"]) - retrans - zero - delayed_resp, 0.0))
        t["h2_flow_time"] = flow
        moved = retrans + zero + delayed_resp + flow
        t["transfer_clean"] = max(_or0(t["transfer"]) - moved, 0.0)
        t["request_clean"] = max(t["request_send"] - delayed_req - max(moved - _or0(t["transfer"]), 0.0), 0.0)
        if t["head_len"] is not None:
            t["body_bytes"] = max(t["resp_bytes"] - t["head_len"], 0)
        elif t["http_version"] == "HTTP/2":
            t["body_bytes"] = t["resp_bytes"]
        clen = t["resp_content_length"]
        t["truncated"] = bool(t["answered"] and clen and t["body_expected"] and t["body_bytes"] is not None
                              and t["body_bytes"] < clen and not conn["kind"].startswith("HTTPS"))
        t["server_reported"] = causes.parse_server_timing(t["server_timing"])
        # An Envoy gateway says how long its upstream took; the rest of what the capture saw as service is the gateway's own time
        t["gateway_time"] = max(t["service"] - t["upstream_time"], 0.0) if t["upstream_time"] is not None and t["service"] is not None else None
        t["cause"], t["cause_share"], flags = causes.classify(t, conn, slow_s)
        t["flags"] = ",".join(flags)


def _or0(v):
    return v or 0.0


def _h1_transactions(s, client, rtt_srv):
    if not s.requests and not s.responses:
        return []
    frames = {p.frame: p for p in s.packets}
    finals = deque(r for r in s.responses if r["status"] >= 200 or r["status"] == SWITCHING_PROTOCOLS)
    pairs = []
    for q in s.requests:
        while finals and finals[0]["start_frame"] < q["start_frame"]:  # its request was never seen, so it cannot answer this one
            pairs.append((None, finals.popleft()))
        pairs.append((q, finals.popleft() if finals else None))
    pairs += [(None, r) for r in finals]
    out = []
    start_seq = lambda r: frames[r["start_frame"]].seq if r["start_frame"] in frames else frames[r["frame"]].seq
    rs = sorted({start_seq(r) for r in s.responses})  # a 100 Continue for the next request also ends this response
    for i, (q, r) in enumerate(pairs):
        if q is None:
            continue  # response whose request was not captured
        next_q = pairs[i + 1][0]["start_frame"] if i + 1 < len(pairs) and pairs[i + 1][0] else 1 << 62
        r_start = r["start_frame"] if r else None
        r_seq = start_seq(r) if r else None
        next_r = next((x for x in rs if r_seq is not None and x > r_seq), 1 << 62)
        req_pk = [p for p in s.packets if p.src == client and p.payload and q["start_frame"] <= p.frame < min(next_q, r_start or 1 << 62)]
        resp_pk = [p for p in s.packets if p.src != client and p.payload and not p.tls_alert_only and r_seq is not None and r_seq <= p.seq < next_r]
        q_first = frames[q["start_frame"]] if q["start_frame"] in frames else frames[q["frame"]]
        q_last = req_pk[-1] if req_pk else q_first
        r_first = frames.get(r_start) if r else None
        useful = [p for p in resp_pk if not p.spurious]  # the receiver had this already, so it does not end the response
        r_last = useful[-1] if useful else r_first
        if r and r["status"] == SWITCHING_PROTOCOLS:  # what follows is not this response, so the connection's life does not count as slow
            r_last = r_first
        out.append(_row(s, q["method"], q["uri"], q["host"], q["version"], r and r["status"], r and r["phrase"],
                        q_first, q_last, r_first, r_last, rtt_srv, sum(p.payload for p in req_pk if not p.retrans),
                        max((p.seq + p.payload for p in resp_pk), default=r_seq or 0) - (r_seq or 0), q["content_length"], r and r["content_length"],
                        r and r["content_type"], r and r["encoding"], r and r["transfer"], r and (r["server_timing"] or _rt(r)),
                        q["xff"], q["request_id"], None))
        out[-1].update(req_headers=q["headers"], resp_headers=r and r["headers"], req_body=q["body"], resp_body=r and r["body"],
                       head_len=r and r["head_len"], last_frame=r_last.frame if r_last else None, upstream_time=r and r["upstream_time"],
                       body_expected=bool(r) and q["method"] not in NO_BODY_METHODS and r["status"] not in NO_BODY_STATUS,
                       **_client(s, q["uri"], q["user_agent"], q["client_ip"], q["client_ip_from"]))
    return out


def _rt(r):
    """Turn X-Response-Time into Server-Timing form so one parser reads both."""
    m = re.fullmatch(r"([0-9.]+)\s*(ms|s)?", r["response_time"] or "")
    if not m:
        return None
    return f"app;dur={float(m[1]) * (1000 if m[2] == 's' else 1)}"


def _h2_transactions(s, client, rtt_srv):
    out = []
    for sid2, st in s.h2.items():
        q, r = st["req"], st["resp"]
        if not q:
            continue
        frames = {p.frame: p for p in s.packets}
        q_first = frames[q["frame"]]
        q_last = st["c_end"] or st.get("last_c") or q_first
        r_first = frames[r["frame"]] if r else None
        r_last = st["s_end"] or st["last_s"] or r_first
        out.append(_row(s, q.get(":method"), q.get(":path"), q.get(":authority"), "HTTP/2", to_int((r or {}).get(":status")), None,
                        q_first, q_last, r_first, r_last, rtt_srv, st["c_data"], st["s_data"],
                        to_int(q.get("content-length")), to_int((r or {}).get("content-length")),
                        (r or {}).get("content-type"), (r or {}).get("content-encoding"), None, (r or {}).get("server-timing"),
                        q.get("x-forwarded-for"), request_id(q.get), sid2))
        out[-1].update(req_headers=_h2_headers(q), resp_headers=_h2_headers(r) if r else None, req_body=None, resp_body=None,
                       head_len=None, last_frame=r_last.frame if r_last else None, grpc_status=st["grpc"], grpc_message=st["grpc_message"],
                       body_expected=bool(r) and q.get(":method") not in NO_BODY_METHODS, upstream_time=envoy_upstream((r or {}).get("x-envoy-upstream-service-time")),
                       **_client(s, q.get(":path"), q.get("user-agent"), *original_client(q.get)))
    return out


def _client(s, uri, user_agent, client_ip, client_ip_from):
    """Who sent a request: the original client from a configured header first, then from a PROXY protocol header, and whether it is a health check."""
    if client_ip is None and s.proxy_client:
        client_ip, client_ip_from = s.proxy_client, f"PROXY {s.proxy_version}"
    return dict(proxy_client=s.proxy_client, original_client=client_ip, original_client_from=client_ip_from, user_agent=user_agent,
                health_check=health_check(uri, user_agent))


def _h2_headers(h):
    return masked_headers((k, v) for k, v in h.items() if k not in ("frame", "t"))


def _row(s, method, uri, host, version, status, phrase, q_first, q_last, r_first, r_last, rtt_srv,
         req_bytes, resp_bytes, req_clen, resp_clen, ctype, enc, transfer, server_timing, xff, rid, h2_stream):
    wait = r_first.t - q_last.t if r_first else None
    service = wait - rtt_srv if wait is not None and rtt_srv is not None else None
    if service is not None and service < 0:
        service = None  # RTT estimate exceeded the wait, so the split is not measurable
    end = r_last or q_last
    return dict(
        stream=s.sid, h2_stream=h2_stream, method=method, uri=privacy.mask_uri(uri), url_template=urls.template(uri), host=host, http_version=version,
        status=status, phrase=phrase, answered=r_first is not None, req_frame=q_first.frame, resp_frame=r_first.frame if r_first else None,
        req_start=q_first.t, req_end=q_last.t, resp_start=r_first.t if r_first else None, resp_end=r_last.t if r_last else None,
        request_send=q_last.t - q_first.t, wait=wait, service=service,
        ttfb=r_first.t - q_first.t if r_first else None, transfer=r_last.t - r_first.t if r_first else None,
        total=end.t - q_first.t if r_first else None, req_bytes=req_bytes, resp_bytes=resp_bytes,
        req_content_length=req_clen, resp_content_length=resp_clen, content_type=ctype, content_encoding=enc,
        transfer_encoding=transfer, server_timing=server_timing, x_forwarded_for=xff, request_id=rid)
