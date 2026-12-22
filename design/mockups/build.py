"""Three main-window mockups using the Tide tokens. Run: python3 build.py && node shot.js"""
import json, random
TK = json.load(open("../system/tokens.json"))
random.seed(7)

def css_vars(mode):
    v = "".join(f"--{k.replace('.','-')}:{c};" for k, c in TK["color"][mode].items())
    v += "".join(f"--tint-{k}:{c[mode]};" for k, c in TK["packet-tints"].items())
    e = TK["packet-error"][mode]; v += f"--err-bg:{e['bg']};--err-fg:{e['fg']};"
    return v

PKTS = [  # (time, src, dst, proto, len, info, tint)
 ("0.000000","10.0.4.21","10.0.4.1","DNS",74,"Standard query 0x3f2a A api.example.net","udp"),
 ("0.000812","10.0.4.1","10.0.4.21","DNS",90,"Standard query response 0x3f2a A api.example.net A 203.0.113.40","udp"),
 ("0.001404","10.0.4.21","203.0.113.40","TCP",66,"51544 → 443 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 WS=256 SACK_PERM","syn-fin"),
 ("0.019877","203.0.113.40","10.0.4.21","TCP",66,"443 → 51544 [SYN, ACK] Seq=0 Ack=1 Win=65535 Len=0 MSS=1400","syn-fin"),
 ("0.019950","10.0.4.21","203.0.113.40","TCP",54,"51544 → 443 [ACK] Seq=1 Ack=1 Win=262656 Len=0","tcp"),
 ("0.020311","10.0.4.21","203.0.113.40","TLSv1.3",571,"Client Hello (SNI=api.example.net)","web"),
 ("0.039106","203.0.113.40","10.0.4.21","TLSv1.3",1454,"Server Hello, Change Cipher Spec, Application Data","web"),
 ("0.039188","10.0.4.21","203.0.113.40","TCP",54,"51544 → 443 [ACK] Seq=518 Ack=1401 Win=262656 Len=0","tcp"),
 ("0.040022","10.0.4.21","203.0.113.40","TLSv1.3",134,"Change Cipher Spec, Application Data","web"),
 ("0.052210","10.0.4.33","198.51.100.7","QUIC",1292,"Initial, DCID=8f2c41a07d3be915, PKN: 0, CRYPTO, PADDING","web"),
 ("0.061003","10.0.4.1","Broadcast","ARP",60,"Who has 10.0.4.57? Tell 10.0.4.1","arp-broadcast"),
 ("0.071559","198.51.100.7","10.0.4.33","QUIC",1250,"Handshake, SCID=c71e0b5a, PKN: 1, CRYPTO","web"),
 ("0.083120","10.0.4.21","203.0.113.40","TCP",1454,"[TCP Retransmission] 51544 → 443 [PSH, ACK] Seq=598 Ack=1401 Len=1400","error"),
 ("0.084001","10.0.4.40","10.0.4.12","SMB2",178,"Create Request File: reports\\q3-traffic.csv","smb-rpc"),
 ("0.084731","10.0.4.12","10.0.4.40","SMB2",210,"Create Response File: reports\\q3-traffic.csv","smb-rpc"),
 ("0.091882","10.0.4.21","10.0.4.9","ICMP",98,"Echo (ping) request id=0x0007, seq=12/3072, ttl=64","icmp"),
 ("0.092140","10.0.4.9","10.0.4.21","ICMP",98,"Echo (ping) reply id=0x0007, seq=12/3072, ttl=64","icmp"),
 ("0.104377","10.0.4.2","224.0.0.5","OSPF",78,"Hello Packet","routing"),
 ("0.120902","203.0.113.40","10.0.4.21","TCP",60,"443 → 51544 [RST] Seq=1401 Win=0 Len=0","rst-abort"),
 ("0.133580","10.0.4.21","10.0.4.1","DNS",80,"Standard query 0x81c0 AAAA cdn.example.org","udp"),
 ("0.134011","10.0.4.1","10.0.4.21","DNS",108,"Standard query response 0x81c0 AAAA cdn.example.org AAAA 2001:db8::25","udp"),
 ("0.141322","10.0.4.33","198.51.100.7","QUIC",84,"Protected Payload (KP0), DCID=c71e0b5a","web"),
 ("0.155009","10.0.4.21","10.0.4.88","TCP",66,"[TCP Previous segment not captured] 49822 → 8080 [ACK] Seq=2897 Ack=1","expert-warn"),
 ("0.160448","10.0.4.88","10.0.4.21","HTTP",412,"HTTP/1.1 200 OK  (application/json)","web"),
 ("0.171230","10.0.4.40","10.0.4.12","DCERPC",206,"Bind: call_id: 2, Fragment: Single, 1 context items","smb-rpc"),
 ("0.182776","10.0.4.21","10.0.4.88","TCP",54,"49822 → 8080 [FIN, ACK] Seq=3255 Ack=359 Len=0","syn-fin"),
 ("0.190331","10.0.4.66","10.0.4.255","NBNS",92,"Name query NB WORKGROUP<1d>","arp-broadcast"),
 ("0.201559","10.0.4.33","198.51.100.7","QUIC",1292,"Protected Payload (KP0), DCID=c71e0b5a","web"),
 ("0.214008","10.0.4.21","203.0.113.41","TCP",66,"51560 → 443 [SYN] Seq=0 Win=64240 Len=0 MSS=1460","syn-fin"),
 ("0.226121","203.0.113.41","10.0.4.21","TCP",66,"443 → 51560 [SYN, ACK] Seq=0 Ack=1 Win=65535 Len=0","syn-fin"),
 ("0.226180","10.0.4.21","203.0.113.41","TCP",54,"51560 → 443 [ACK] Seq=1 Ack=1 Win=262656 Len=0","tcp"),
 ("0.226502","10.0.4.21","203.0.113.41","TLSv1.3",583,"Client Hello (SNI=cdn.example.org)","web"),
]
SEL = 5  # Client Hello

TREE = [  # (depth, open?, text, selected)
 (0,False,"Frame 6: 571 bytes on wire (4568 bits), 571 bytes captured (4568 bits) on interface \\Device\\NPF_{4D2…}, id 0",0),
 (0,False,"Ethernet II, Src: Intel_3a:9c:51 (a4:c3:f0:3a:9c:51), Dst: Ubiquiti_1e:02:7f (74:ac:b9:1e:02:7f)",0),
 (0,False,"Internet Protocol Version 4, Src: 10.0.4.21, Dst: 203.0.113.40",0),
 (0,False,"Transmission Control Protocol, Src Port: 51544, Dst Port: 443, Seq: 1, Ack: 1, Len: 517",0),
 (0,True,"Transport Layer Security",0),
 (1,True,"TLSv1.3 Record Layer: Handshake Protocol: Client Hello",0),
 (2,True,"Handshake Protocol: Client Hello",0),
 (3,False,"Cipher Suites (16 suites)",0),
 (3,True,"Extension: server_name (len=20) name=api.example.net",0),
 (4,True,"Server Name Indication extension",0),
 (5,None,"Server Name Type: host_name (0)",0),
 (5,None,"Server Name length: 15",0),
 (5,None,"Server Name: api.example.net",1),
 (3,False,"Extension: supported_versions (len=5) TLS 1.3, TLS 1.2",0),
 (3,False,"Extension: key_share (len=38) x25519",0),
]

def hexdump(n=571, hl=(120,135), rows=None):
    b=[random.randrange(256) for _ in range(n)]
    name=b"api.example.net"; b[hl[0]:hl[1]]=list(name)
    out=[]
    for r in range(0, n, 16):
        if rows and r//16 >= rows: break
        hx=[]; asc=[]
        for i in range(r, min(r+16, n)):
            c="hl" if hl[0]<=i<hl[1] else ""
            sp=' class="g8"' if i-r==8 else ""
            hx.append(f'<i class="{c}"{sp}>{b[i]:02x}</i>')
            ch=chr(b[i]) if 32<=b[i]<127 else "·"
            ch={"<":"&lt;",">":"&gt;","&":"&amp;"}.get(ch,ch)
            asc.append(f'<i class="{c} {"np" if ch=="·" else ""}">{ch}</i>')
        out.append(f'<div class="hr"><span class="off">{r:04x}</span><span class="hx">{"".join(hx)}</span><span class="as">{"".join(asc)}</span></div>')
    return "".join(out)

def ic(name):
    P={"rec":'<circle cx="8" cy="8" r="5" fill="currentColor"/>',
       "stop":'<rect x="3.5" y="3.5" width="9" height="9" fill="none" stroke="currentColor" stroke-width="1.5"/>',
       "restart":'<path d="M12.5 8a4.5 4.5 0 1 1-1.3-3.2M12.5 2.5v3h-3" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="butt" stroke-linejoin="miter"/>',
       "open":'<path d="M2.5 4.5h4l1 1.5h6v6.5h-11z" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linejoin="miter"/>',
       "save":'<path d="M3 3h8l2 2v8H3zM5.5 3v3h5V3M5.5 13V9.5h5V13" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linejoin="miter"/>',
       "close":'<path d="M4 4l8 8M12 4l-8 8" stroke="currentColor" stroke-width="1.5" stroke-linecap="butt"/>',
       "reload":'<path d="M12.5 8A4.5 4.5 0 1 1 8 3.5h3M9.5 1.5l2 2-2 2" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="butt" stroke-linejoin="miter"/>',
       "find":'<circle cx="7" cy="7" r="3.75" fill="none" stroke="currentColor" stroke-width="1.5"/><path d="M10 10l3.5 3.5" stroke="currentColor" stroke-width="1.5" stroke-linecap="butt"/>',
       "back":'<path d="M9.5 3.5L5 8l4.5 4.5" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="butt" stroke-linejoin="miter"/>',
       "fwd":'<path d="M6.5 3.5L11 8l-4.5 4.5" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="butt" stroke-linejoin="miter"/>',
       "goto":'<path d="M3 8h8M8 4.5L11.5 8 8 11.5M13 3v10" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="butt" stroke-linejoin="miter"/>',
       "first":'<path d="M3.5 3v10M11.5 3.5L7 8l4.5 4.5" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="butt" stroke-linejoin="miter"/>',
       "last":'<path d="M12.5 3v10M4.5 3.5L9 8l-4.5 4.5" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="butt" stroke-linejoin="miter"/>',
       "auto":'<path d="M8 2.5v9M4.5 8.5L8 12l3.5-3.5M3 13.5h10" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="butt" stroke-linejoin="miter"/>',
       "color":'<path d="M3 4.5h10M3 8h10M3 11.5h10" stroke="currentColor" stroke-width="2.2" stroke-linecap="butt"/>',
       "zin":'<circle cx="7" cy="7" r="3.75" fill="none" stroke="currentColor" stroke-width="1.5"/><path d="M10 10l3.5 3.5M5 7h4M7 5v4" stroke="currentColor" stroke-width="1.5" stroke-linecap="butt"/>',
       "zout":'<circle cx="7" cy="7" r="3.75" fill="none" stroke="currentColor" stroke-width="1.5"/><path d="M10 10l3.5 3.5M5 7h4" stroke="currentColor" stroke-width="1.5" stroke-linecap="butt"/>',
       "cols":'<path d="M2.5 3.5h11v9h-11zM6.5 3.5v9M10 3.5v9" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linejoin="miter"/>',
       "mark":'<path d="M4 2.5h8v11L8 10.5 4 13.5z" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linejoin="miter"/>',
       "chev":'<path d="M3 1.5L6 4.5 3 7.5" fill="none" stroke="currentColor" stroke-width="1.4" stroke-linecap="butt" stroke-linejoin="miter"/>',
       "chevd":'<path d="M1.5 3L4.5 6 7.5 3" fill="none" stroke="currentColor" stroke-width="1.4" stroke-linecap="butt" stroke-linejoin="miter"/>',
    }
    vb = "0 0 9 9" if name.startswith("chev") else "0 0 16 16"
    sz = 9 if name.startswith("chev") else 16
    return f'<svg width="{sz}" height="{sz}" viewBox="{vb}">{P[name]}</svg>'

CSS = open("tide.css").read()

def page(mode, density, filt, layout, live):
    rh = {"compact":18,"default":20}[density]
    menus="".join(f"<span>{m}</span>" for m in "File Edit View Go Capture Analyze Statistics Telephony Wireless Tools Help".split())
    tb=lambda names: "".join(f'<button class="tb {"rec" if n=="rec" else ""}" title="{n}">{ic(n)}</button>' for n in names)
    toolbar=f'<div class="toolbar">{tb(["rec","stop","restart"])}<i class="sep"></i>{tb(["open","save","close","reload"])}<i class="sep"></i>{tb(["find","back","fwd","goto","first","last","auto"])}<i class="sep"></i>{tb(["color","zin","zout","cols"])}</div>'
    ftxt, fstate, fmsg = filt
    fbar=f'''<div class="filter {fstate}"><span class="fmark">{ic("mark")}</span><div class="fin">{ftxt}</div><span class="fhint">{"Ctrl+/" if not ftxt else ""}</span><button class="btn ghost">Apply</button></div>{fmsg}'''
    if live: fbar += '<div class="prog"><i style="width:38%"></i></div>'
    rows=[]
    for i,(t,s,d,p,l,info,tint) in enumerate(PKTS):
        cls=["row"]; style=""
        if i==SEL: cls.append("sel")
        elif tint=="error": cls.append("err")
        else: style=f"background:var(--tint-{tint})"
        stripe=f'<i class="stripe" style="background:var(--tint-{tint}-base,var(--accent))"></i>' if i==SEL else ""
        rel = '<i class="rel on"></i>' if p in("TCP","TLSv1.3") and "203.0.113.40" in (s,d) else '<i class="rel"></i>'
        mk = '<i class="mk"></i>' if i in (12,18) else ""
        prov = " prov" if live and i>=26 else ""
        rows.append(f'<div class="{" ".join(cls)}{prov}" style="{style}">{stripe}<span class="c no">{mk}{rel}{i+1}</span><span class="c tm">{t}</span><span class="c ad">{s}</span><span class="c ad">{d}</span><span class="c pr">{p}</span><span class="c ln">{l}</span><span class="c inf">{info}</span></div>')
    plist=f'''<div class="pane plist"><div class="hdr"><span class="c no">No.</span><span class="c tm">Time <b>▲</b></span><span class="c ad">Source</span><span class="c ad">Destination</span><span class="c pr">Protocol</span><span class="c ln">Length</span><span class="c inf">Info</span></div><div class="rows">{"".join(rows)}</div><div class="minimap"><i style="top:37%" class="m-err"></i><i style="top:56%" class="m-mark"></i><i style="top:38%" class="m-mark"></i><i class="thumb"></i></div></div>'''
    tr=[]
    for dpt,op,txt,sel in TREE:
        chev = ic("chevd") if op else (ic("chev") if op is False else "")
        if ":" in txt and op is None:
            k,v=txt.split(":",1); body=f'<span class="k">{k}:</span><span class="v">{v}</span>'
        else: body=f'<span class="{"proto" if dpt==0 else "v"}">{txt}</span>'
        tr.append(f'<div class="trow {"tsel" if sel else ""}" style="padding-left:{8+dpt*16}px"><span class="chev">{chev}</span>{body}</div>')
    tree=f'<div class="pane tree">{"".join(tr)}</div>'
    hexv=f'<div class="pane hex"><div class="hexbody">{hexdump(rows=None)}</div><div class="tabs"><span class="tab on">Frame (571 bytes)</span><span class="tab">Decrypted TLS (512 bytes)</span></div></div>'
    if layout=="stacked":
        work=f'<div class="work stacked">{plist}<div class="split"></div>{tree}<div class="split"></div>{hexv}</div>'
    else:
        work=f'<div class="work side">{plist}<div class="vsplit"></div><div class="rightcol">{tree}<div class="split"></div>{hexv}</div></div>'
    badges = ""
    if live: badges += '<span class="badge ok"><i class="pulse"></i>Capturing on Ethernet 2</span><span class="badge prov">Provisional</span><span class="badge info">Bounded RAM</span>'
    counts = "Packets: 4,812,907 · Displayed: 4,812,907 (100.0%)" if live else "Packets: 12,004,331 · Displayed: 18,240 (0.2%) · Load time: 0:03.412"
    status=f'''<div class="status"><span class="sl"><i class="dot warn"></i>{badges}<span>Server Name (tls.handshake.extensions_server_name), 15 bytes</span></span><span class="sm">{counts}</span><span class="sr">Profile: Default</span></div>'''
    title = "corp-uplink-0412.pcapng — Packetide" if not live else "Capturing from Ethernet 2 — Packetide"
    return f'''<!DOCTYPE html><html><head><meta charset="utf-8"><title>{title}</title><style>:root{{{css_vars(mode)}--rh:{rh}px}}{CSS}</style></head>
<body class="{mode} {density}"><div class="win"><div class="titlebar"><img src="../logo/final/packetide-icon.svg" width="16"><span>{title}</span><span class="wc">—&nbsp;&nbsp;☐&nbsp;&nbsp;✕</span></div>
<div class="menubar">{menus}</div>{toolbar}{fbar}{work}{status}</div></body></html>'''

VARIANTS = {
 "1-dark-stacked": ("dark","default",('<span class="o">!</span><span class="f">mdns</span><span class="o"> &amp;&amp; </span><span class="f">frame.time_relative</span><span class="o"> &lt; </span><span class="l">0.25</span>',"applied",""),"stacked",False),
 "2-light-filter-error": ("light","default",('<span class="f">tcp.prot</span><span class="o"> == </span><span class="l">443</span>',"invalid",'<div class="ferr"><span class="caret">^^^^^^^^</span> Unknown field <code>tcp.prot</code>. Did you mean <code>tcp.port</code>?</div>'),"stacked",False),
 "3-dark-live-side": ("dark","compact",("","empty",""),"side",True),
}
for name,(mode,dens,filt,lay,live) in VARIANTS.items():
    open(f"{name}.html","w").write(page(mode,dens,filt,lay,live))
print("ok")
