#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Real-world candidate screening: app access, exit-IP intelligence and DNS path."""
from __future__ import annotations
import argparse, json, os, subprocess, tempfile, time, urllib.parse, sys
from pathlib import Path
SCRIPT_DIR=Path(__file__).resolve().parent
sys.path.insert(0,str(SCRIPT_DIR))
import requests, yaml
from cloud_robot import read_candidates, region_rank
from generate_mihomo_config import build_config
from identity import current_run_id, endpoint_id as canonical_endpoint_id, evidence_binding

APP_PROBES = (
    ("chatgpt", "https://chatgpt.com/backend-api/me", {200, 301, 302, 401}),
    ("gemini", "https://gemini.google.com/", {200, 301, 302}),
    ("roblox", "https://www.roblox.com/", {200, 301, 302}),
    ("claude_ai", "https://claude.ai/", {200, 301, 302}),
    ("anthropic", "https://www.anthropic.com/", {200, 301, 302}),
)
def curl(proxy, url, timeout, body=False):
    args = ["curl", "-sS", "-L", "--connect-timeout", "4", "--max-time", str(timeout),
            "-x", proxy, "-o", "-", "-w", "\n__SMARTSUB__%{http_code}|%{time_connect}|%{time_appconnect}|%{time_total}", url]
    try:
        p = subprocess.run(args, capture_output=True, text=True, timeout=timeout+2)
        text = p.stdout
        marker = "\n__SMARTSUB__"
        payload, metrics = text.rsplit(marker, 1) if marker in text else ("", "")
        fields = metrics.strip().split("|")
        status = int(fields[0]) if fields and fields[0].isdigit() else 0
        def ms(i):
            try: return round(float(fields[i])*1000, 1)
            except (ValueError, IndexError): return None
        return {"status": status, "connect_ms": ms(1), "tls_ms": ms(2), "total_ms": ms(3),
                "error": (p.stderr.strip()[-220:] if p.returncode else None), "body": payload[:12000]}
    except subprocess.TimeoutExpired:
        return {"status": 0, "error": "timeout", "total_ms": timeout*1000}
def json_through(proxy, url, timeout=7):
    r = requests.get(url, proxies={"http":proxy,"https":proxy}, timeout=timeout,
                     headers={"User-Agent":"SmartSub-RealWorld-Check/1.0"})
    r.raise_for_status()
    return r.json()
def find_ip(obj):
    if isinstance(obj, str):
        import ipaddress
        try:
            ipaddress.ip_address(obj); return obj
        except ValueError: return None
    if isinstance(obj, dict):
        for key in ("ip","query","address","ipv4"):
            if key in obj:
                found=find_ip(obj[key])
                if found:return found
        for value in obj.values():
            found=find_ip(value)
            if found:return found
    if isinstance(obj,list):
        for value in obj:
            found=find_ip(value)
            if found:return found
    return None
def summarize_ip(data):
    if not isinstance(data,dict): return {"lookup":"invalid_response"}
    # Keep report compact and avoid copying provider payloads wholesale.
    out={}
    for key in ("ip","country_code","country","city","asn","org","isp","hostname","verdict","score","reputation","is_vpn","is_proxy","is_tor","is_hosting","is_datacenter"):
        if key in data: out[key]=data[key]
    for key in ("location","network","flags","privacy","health","type","categories"):
        if key in data and isinstance(data[key],(dict,str,int,float,bool)): out[key]=data[key]
    return out
def select_diverse(candidates, limit):
    """Round-robin countries within the preferred region order."""
    buckets={}
    for item in sorted(candidates,key=lambda n:(region_rank(n["country"]),n["country"],n["protocol"],n["name"])):
        buckets.setdefault(item["country"],[]).append(item)
    countries=sorted(buckets,key=lambda country:(region_rank(country),country))
    selected=[]
    while len(selected)<limit:
        advanced=False
        for country in countries:
            if buckets[country]:
                selected.append(buckets[country].pop(0)); advanced=True
                if len(selected)>=limit: break
        if not advanced: break
    return selected
def test_candidate(candidate, mihomo, port, timeout):
    proxy=dict(candidate["proxy"]); proxy["name"]="candidate"
    config=build_config(proxy,port,"warning")
    config["dns"]={"enable":True,"listen":"127.0.0.1:1053","enhanced-mode":"fake-ip",
        "nameserver":["https://1.1.1.1/dns-query","https://8.8.8.8/dns-query"],
        "proxy-server-nameserver":["https://1.1.1.1/dns-query"]}
    result={"id":candidate["id"],"node_id":candidate.get("node_id",candidate["id"]),
            "endpoint_id":candidate.get("endpoint_id") or canonical_endpoint_id(candidate["proxy"]),
            "name":candidate["name"],"country_hint":candidate["country"],
            "protocol":candidate["protocol"],"apps":{},"evidence":[],"passed":False,"ip_intel":{},"dns":{}}
    with tempfile.TemporaryDirectory(prefix="smartsub-real-") as td:
        d=Path(td); cfg=d/"config.yaml"; cfg.write_text(yaml.safe_dump(config,allow_unicode=True,sort_keys=False),encoding="utf-8")
        log=d/"mihomo.log"
        with log.open("wb") as stream:
            proc=subprocess.Popen([str(mihomo),"-d",str(d),"-f",str(cfg)],stdout=stream,stderr=subprocess.STDOUT)
            local=f"http://127.0.0.1:{port}"
            try:
                ready=False; deadline=time.monotonic()+8
                while time.monotonic()<deadline and proc.poll() is None:
                    r=curl(local,"https://www.google.com/generate_204",3)
                    if r["status"] in (200,204,301,302): ready=True; break
                    time.sleep(.4)
                result["mihomo_ready"]=ready
                if not ready:
                    result["failure"]="mihomo_proxy_bootstrap_failed"
                    result["mihomo_log"]=log.read_text(encoding="utf-8",errors="replace")[-700:]
                    return result
                for name,url,accepted in APP_PROBES:
                    probe=curl(local,url,timeout)
                    probe["ok"]=probe["status"] in accepted and not probe.get("error")
                    probe.pop("body",None)
                    result["apps"][name]=probe
                # Resolve a real domain through the proxy and check DoH response shape.
                dns=curl(local,"https://dns.google/resolve?name=claude.ai&type=A",timeout,body=True)
                try:
                    raw=dns.pop("body","")
                    obj=json.loads(raw) if raw else {}
                    dns["answer_count"]=len(obj.get("Answer",[]) or [])
                    dns["ok"]=dns["status"]==200 and dns["answer_count"]>0
                except Exception: dns["ok"]=False; dns["parse_error"]="invalid_dns_json"
                result["dns"]["doh_via_proxy"]=dns
                # Identify the proxy's actual exit IP and enrich it with reputation/network data.
                try:
                    summary=json_through(local,"https://iplogs.com/v1/summary",timeout=7)
                    exit_ip=find_ip(summary)
                    result["ip_intel"]["exit_ip"]=exit_ip
                    result["ip_intel"]["summary"]=summarize_ip(summary)
                    if exit_ip:
                        try:
                            intel=json_through(local,f"https://iplogs.com/v1/check/{urllib.parse.quote(exit_ip,safe='')}",timeout=7)
                            result["ip_intel"]["reputation"]=summarize_ip(intel)
                        except Exception as exc: result["ip_intel"]["reputation_error"]=str(exc)[:180]
                except Exception as exc: result["ip_intel"]["lookup_error"]=str(exc)[:180]
                # Application observations are bound to the observed exit IP, never to a
                # display name or an assumed node identity.
                exit_ip=result["ip_intel"].get("exit_ip")
                observer={"kind":"github_runner" if os.getenv("GITHUB_ACTIONS")=="true" else "other",
                          "region":os.getenv("SMARTSUB_RUNNER_REGION"),
                          "egress_ip":os.getenv("SMARTSUB_RUNNER_EGRESS_IP")}
                observed_at=time.strftime("%Y-%m-%dT%H:%M:%SZ",time.gmtime())
                if exit_ip:
                    binding=evidence_binding("application",exit_ip=exit_ip)
                    for app_name,app_result in result["apps"].items():
                        result["evidence"].append({
                            "evidence_id":f"{result['node_id']}:{app_name}:{observed_at}",
                            "evidence_type":"application","observed_at":observed_at,
                            "observer":observer,"binding":binding,
                            "result":{"app":app_name,**app_result}
                        })
                result["passed"]=all(x.get("ok") for x in result["apps"].values()) and result["dns"]["doh_via_proxy"].get("ok") is True
                if not result["passed"]:
                    result["failure"]="one_or_more_real_world_probes_failed"
                return result
            finally:
                if proc.poll() is None:
                    proc.terminate()
                    try: proc.wait(timeout=3)
                    except subprocess.TimeoutExpired: proc.kill(); proc.wait(timeout=3)
def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("--input",default="sub/high_quality_nodes.txt")
    ap.add_argument("--mihomo",default="./mihomo")
    ap.add_argument("--max-candidates",type=int,default=40)
    ap.add_argument("--timeout",type=int,default=6)
    ap.add_argument("--port",type=int,default=18890)
    ap.add_argument("--output-yaml",default="test_nodes_provisional.yaml")
    ap.add_argument("--output-uris",default="test_nodes_provisional.txt")
    ap.add_argument("--report",default="realworld_quality_report.json")
    args=ap.parse_args()
    all_candidates,parse_errors=read_candidates(Path(args.input),100000)
    candidates=select_diverse(all_candidates,args.max_candidates)
    if not candidates: raise SystemExit(f"No candidates parsed: {len(parse_errors)}")
    mihomo=Path(args.mihomo).resolve()
    if not mihomo.is_file(): raise SystemExit(f"Mihomo not found: {mihomo}")
    passed=[]; details=[]
    for i,c in enumerate(candidates,1):
        row=test_candidate(c,mihomo,args.port+i,args.timeout); details.append(row)
        print(f"[REALWORLD {i}/{len(candidates)}] {c['country']} {c['protocol']} passed={row['passed']} fail={row.get('failure','-')}")
        if row["passed"]:
            p=dict(c["proxy"]); p["name"]=c["name"]; passed.append((c,p))
    # Keep only nodes that actually reached all target services and proxy DNS.
    from cloud_robot import make_profile
    profile=make_profile([p for _,p in passed])
    Path(args.output_yaml).write_text(yaml.safe_dump(profile,allow_unicode=True,sort_keys=False),encoding="utf-8")
    Path(args.output_uris).write_text("".join(c["uri"]+"\n" for c,_ in passed),encoding="utf-8")
    report={"schema_version":1,"run_id":current_run_id(),"standard":"real-world usability v1","generated_at":time.strftime("%Y-%m-%dT%H:%M:%SZ",time.gmtime()),
        "policy":{"targets":[n for n,_,_ in APP_PROBES],"required_all_apps":True,"dns_over_https_through_proxy":True,
                  "ip_intel":"iplogs.com keyless lookup; informational signals, not an automatic reject"},
        "summary":{"candidates_available":len(all_candidates),"candidates_tested":len(candidates),"passed":len(passed),"rejected":len(candidates)-len(passed),
                   "parse_errors":len(parse_errors),"webrtc":"not measurable in headless curl; client-side browser check required"},
        "results":details,"parse_errors":parse_errors[:100]}
    Path(args.report).write_text(json.dumps(report,ensure_ascii=False,indent=2)+"\n",encoding="utf-8")
    print(f"REALWORLD_POOL_OK tested={len(candidates)} passed={len(passed)} parse_errors={len(parse_errors)}")
    summary=os.getenv("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary,"a",encoding="utf-8") as f:
            f.write("### Real-world usability screening\n")
            f.write(f"- Tested: **{len(candidates)}**; passed all app + proxy-DNS probes: **{len(passed)}**\n")
            f.write("- Targets: ChatGPT, Gemini, Roblox, Claude.ai, Anthropic.com\n")
            f.write("- Exit IP/ASN/reputation are recorded as informational signals\n")
            f.write("- WebRTC requires a real browser/client and is explicitly not inferred from curl\n")
    return 0
if __name__=="__main__": raise SystemExit(main())
