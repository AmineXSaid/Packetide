"""Single source for Packetide colour tokens. Writes tokens.json and prints a contrast report."""
import json
T = {
 "dark": {
  "bg.app":"#15181D","bg.surface":"#1A1E24","bg.raised":"#20252C","bg.row-alt":"#181B21",
  "bg.hover":"#242A32","bg.selected":"#3A311E","bg.selected-unfocused":"#2A2F37","bg.input":"#111418",
  "border.subtle":"#262B33","border.strong":"#363C46",
  "text.primary":"#E6E8EB","text.secondary":"#A0A7B1","text.disabled":"#6E7580",
  "accent":"#F2B22E","accent.text":"#F2B22E","on-accent":"#1A1408","focus":"#F2B22E",
  "success":"#86B092","danger":"#DE8573","info":"#8EAACB",
  "filter.valid":"#1C2A21","filter.invalid":"#36201C","filter.warn":"#33291A",
  "hex.highlight":"#4A3C1E","hex.hover":"#2C3440",
 },
 "light": {
  "bg.app":"#E7EAEE","bg.surface":"#FFFFFF","bg.raised":"#F6F7F9","bg.row-alt":"#F7F8FA",
  "bg.hover":"#ECEFF3","bg.selected":"#FBE8BC","bg.selected-unfocused":"#E3E6EB","bg.input":"#FFFFFF",
  "border.subtle":"#E1E4E9","border.strong":"#C6CBD3",
  "text.primary":"#1A1408","text.secondary":"#545C66","text.disabled":"#868D97",
  "accent":"#F2B22E","accent.text":"#8A5A00","on-accent":"#1A1408","focus":"#A87400",
  "success":"#2F6E44","danger":"#A8402E","info":"#3A6390",
  "filter.valid":"#E3F3E7","filter.invalid":"#FBE3DE","filter.warn":"#FCF0D2",
  "hex.highlight":"#F8DE9E","hex.hover":"#E4EAF2",
 },
}
# Packet colouring-rule tints: (dark bg, light bg). Text stays text.primary except "error".
TINTS = {
 "tcp":("#1D2430","#E8EEF7"),"udp":("#1B282C","#E3F2F2"),"web":("#212A1E","#ECF4E2"),
 "smb-rpc":("#25222F","#EEEAF6"),"icmp":("#2B2130","#F3E7F5"),"arp-broadcast":("#2A2620","#F6F0E3"),
 "routing":("#29291E","#F4F3DF"),"syn-fin":("#262A31","#E8EAEE"),"rst-abort":("#33201D","#F8E0DA"),
 "expert-warn":("#33291A","#FBEFD3"),
}
ERROR = {"dark":("#3B1C18","#F2A898"),"light":("#5A1C14","#FFE1DA")}  # (bg, fg): Bad TCP, checksum errors

def lum(h):
    c=[int(h[i:i+2],16)/255 for i in (1,3,5)]
    c=[x/12.92 if x<=0.03928 else ((x+0.055)/1.055)**2.4 for x in c]
    return 0.2126*c[0]+0.7152*c[1]+0.0722*c[2]
def cr(a,b):
    la,lb=sorted((lum(a),lum(b)),reverse=True); return (la+0.05)/(lb+0.05)

if __name__=="__main__":
    out={"color":T,"packet-tints":{k:{"dark":v[0],"light":v[1]} for k,v in TINTS.items()},"packet-error":{m:{"bg":v[0],"fg":v[1]} for m,v in ERROR.items()}}
    json.dump(out,open("tokens.json","w"),indent=2)
    for m,t in T.items():
        print(f"## {m}")
        for fg in ("text.primary","text.secondary","text.disabled","accent.text","success","danger","info"):
            for bg in ("bg.surface","bg.raised","bg.selected","bg.hover"):
                print(f"{fg:15} on {bg:22} {cr(t[fg],t[bg]):5.2f}")
        print(f"{'focus':15} on {'bg.surface':22} {cr(t['focus'],t['bg.surface']):5.2f}")
        print(f"{'on-accent':15} on {'accent':22} {cr(t['on-accent'],t['accent']):5.2f}")
        for k,v in TINTS.items():
            bg=v[0] if m=="dark" else v[1]; print(f"text.primary    on tint.{k:16} {cr(t['text.primary'],bg):5.2f}")
        print(f"error fg on error bg {cr(ERROR[m][1],ERROR[m][0]):5.2f}")
