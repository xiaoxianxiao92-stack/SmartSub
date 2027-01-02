#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Cloud-side strict admission gate with measured egress identity."""
from __future__ import annotations
import argparse, datetime as dt, hashlib, ipaddress, json, os, re, socket, subprocess, sys, tempfile, time, urllib.parse
from collections import Counter
from pathlib import Path
import requests
import yaml
SCRIPT_DIR=Path(__file__).resolve().parent
sys.path.insert(0,str(SCRIPT_DIR))
from generate_mihomo_config import build_proxy, build_config
from identity import current_run_id, node_id as canonical_node_id, endpoint_id as canonical_endpoint_id

APP_PROBES=(
 ("chatgpt","https://chatgpt.com/backend-api/me",{200,301,302,401}),
 ("gemini","https://gemini.google.com/",{200,301,302}),
 ("roblox","https://www.roblox.com/",{200,301,302}),
)
EUROPE={"GB","DE","FR","NL","BE","CH","AT","SE","NO","DK","FI","IE","ES","IT","PT","PL","CZ","RO","BG","GR","HU","SK","SI","HR","LT","LV","EE","IS","LU","UA"}
ASIA={"JP","KR","TW","SG","HK","MY","TH","IN","ID","PH","VN","KH","LA","BD","NP","LK","PK","MN"}

def utc_now(): return dt.datetime.now(dt.timezone.utc)
def utc_date(): return utc_now().date()
def extract_country(uri,proxy):
 label=urllib.parse.unquote(urllib.parse.urlsplit(uri).fragment or "")
 m=re.search(r"\b([A-Z]{2})\b",label)
 if m:return m.group(1)
 m=re.search(r"(?:^|[-_ ])([A-Z]{2})(?:[-_ ]|$)",str(proxy.get("name","")))
 return m.group(1) if m else "UNK"
def region_name(country):
 if country=="US": return "US"
 if country in EUROPE:return "Europe"
 if country in ASIA:return "Asia"
 return "Other"
def region_rank(country):
 return {"US":0,"Europe":1,"Asia":2,"Other":3}[region_name(country)]
def stable_node_id(proxy): return canonical_node_id(proxy)

def read_candidates(path,limit):
 candidates,errors=[],[]
 seen=set()
 for line_no,raw in enumerate(path.read_text(encoding="utf-8-sig").splitlines(),1):
  uri=raw.strip().replace("&amp;","&")
  if not uri or uri.startswith("#"):continue
  try:
   proxy=build_proxy(uri); country=extract_country(uri,proxy); node_id=stable_node_id(proxy)
   if node_id in seen:continue
   seen.add(node_id)
   candidates.append({"id":node_id,"node_id":node_id,"endpoint_id":canonical_endpoint_id(proxy),"uri":uri,"proxy":proxy,"country":country,"protocol":proxy.get("type","unknown"),"name":urllib.parse.unquote(urllib.parse.urlsplit(uri).fragment) or f"{country} {proxy.get('type', 'node').upper()} {line_no}"})
  except Exception as exc:errors.append({"line":line_no,"error":str(exc)})
 candidates.sort(key=lambda n:(region_rank(n["country"]),n["country"],n["protocol"],n["name"]))
 return candidates[:limit],errors

def read_historical_seed_candidates(state, max_commits=500):
 """Recover missing bootstrap URIs from committed raw-candidate history."""
 records=state.get("nodes",{}) if isinstance(state,dict) else {}
 wanted=set()
 for node_id,record in records.items():
  if not isinstance(record,dict) or record.get("uri"):
   continue
  try:
   has_streak=int(record.get("pass_streak",0) or 0)>0
  except (TypeError,ValueError):
   has_streak=False
  if record.get("carryover_seed") or record.get("status")=="bootstrap_observed" or has_streak:
   wanted.add(node_id)
 if not wanted:
  return []
 try:
  history=subprocess.run(
   ["git","log","--all","--format=%H","-n",str(max_commits),"--","test_nodes_raw_candidates.txt"],
   capture_output=True,text=True,timeout=30
  )
 except (OSError,subprocess.TimeoutExpired):
  return []
 if history.returncode!=0:
  return []
 commits=[line.strip() for line in history.stdout.splitlines() if re.fullmatch(r"[0-9a-f]{40}",line.strip())]
 recovered={}
 with tempfile.TemporaryDirectory(prefix="smartsub-carryover-history-") as temp:
  snapshot=Path(temp)/"raw_candidates.txt"
  for commit in commits:
   try:
    result=subprocess.run(
     ["git","show",f"{commit}:test_nodes_raw_candidates.txt"],
     capture_output=True,text=True,timeout=15
    )
   except (OSError,subprocess.TimeoutExpired):
    continue
   if result.returncode!=0 or not result.stdout.strip():
    continue
   snapshot.write_text(result.stdout,encoding="utf-8")
   candidates,_=read_candidates(snapshot,10000)
   for candidate in candidates:
    node_id=candidate["node_id"]
    if node_id in wanted and node_id not in recovered:
     recovered[node_id]=candidate
   if len(recovered)==len(wanted):
    break
 return list(recovered.values())


def merge_carryover_candidates(current, carryover, state):
 """Re-test bootstrap seeds and protect nodes with an in-progress pass streak."""
 records=state.setdefault("nodes",{})
 lookup={candidate["node_id"]:candidate for candidate in [*carryover,*current]}
 seeds=[];missing=[]
 for node_id,record in records.items():
  if not isinstance(record,dict):
   continue
  try:
   has_streak=int(record.get("pass_streak",0) or 0)>0
  except (TypeError,ValueError):
   has_streak=False
  if not (record.get("carryover_seed") or record.get("status")=="bootstrap_observed" or has_streak):
   continue
  candidate=lookup.get(node_id)
  if candidate is None and record.get("uri"):
   try:
    proxy=build_proxy(record["uri"]); parsed_id=stable_node_id(proxy)
    if parsed_id==node_id:
     candidate={"id":node_id,"node_id":node_id,"endpoint_id":canonical_endpoint_id(proxy),"uri":record["uri"],"proxy":proxy,"country":extract_country(record["uri"],proxy),"protocol":proxy.get("type","unknown"),"name":record.get("name") or node_id[:12]}
   except Exception:
    candidate=None
  if candidate is None:missing.append(node_id)
  else:seeds.append(candidate)
 merged=[];seen=set()
 for candidate in [*seeds,*current]:
  node_id=candidate["node_id"]
  if node_id in seen:continue
  seen.add(node_id);merged.append(candidate)
 return merged,len(seeds),missing

def _find_ip(value):
 if isinstance(value,str):
  try:return ipaddress.ip_address(value).compressed
  except ValueError:return None
 if isinstance(value,dict):
  for key in ("ip","query","address","ipv4"):
   if key in value:
    found=_find_ip(value[key])
    if found:return found
  for child in value.values():
   found=_find_ip(child)
   if found:return found
 if isinstance(value,list):
  for child in value:
   found=_find_ip(child)
   if found:return found
 return None

def parse_exit_identity(data):
 """Normalize both flat /v1/summary and nested ip_info response shapes."""
 if not isinstance(data,dict): raise ValueError("invalid_ip_intel_response")
 info=data.get("ip_info") if isinstance(data.get("ip_info"),dict) else data
 ip=_find_ip(info) or _find_ip(data)
 country_code=info.get("country_code") or data.get("country_code")
 country_name=info.get("country") or data.get("country")
 asn=info.get("asn") or data.get("asn")
 return {"exit_ip":ip,"exit_country":str(country_code).upper() if country_code else None,
  "exit_country_name":country_name,"exit_asn":str(asn) if asn else None}

def lookup_exit_identity(proxy_url,timeout):
 """Return observed public IP, ISO country code/name and ASN from IPLogs."""
 response=requests.get("https://iplogs.com/v1/summary",
  proxies={"http":proxy_url,"https":proxy_url},timeout=timeout,
  headers={"User-Agent":"SmartSub-CloudRobot/1.0"})
 response.raise_for_status()
 return parse_exit_identity(response.json())

def compare_exit_observations(first,second):
 keys=("exit_ip","exit_country","exit_asn")
 if any(not first.get(k) or not second.get(k) for k in keys):
  return {"status":"unknown","stable":False,"reason":"exit_identity_incomplete","first":first,"second":second}
 changed=[k for k in keys if first.get(k)!=second.get(k)]
 if changed:
  return {"status":"rotating","stable":False,"reason":"exit_identity_changed_within_run","changed_fields":changed,"first":first,"second":second}
 result=dict(second)
 result.update({"status":"stable","stable":True,"first":first,"second":second})
 return result

def curl_probe(proxy_url,url,accepted,timeout):
 cmd=["curl","-sS","-L","--connect-timeout","5","--max-time",str(timeout),"-o",os.devnull,"-w","%{http_code}|%{time_connect}|%{time_appconnect}|%{time_total}","-x",proxy_url,url]
 try:
  result=subprocess.run(cmd,capture_output=True,text=True,timeout=timeout+3)
  parts=result.stdout.strip().split("|")
  try: status=int(parts[0])
  except (ValueError,IndexError): status=0
  def milliseconds(index):
   try:return round(float(parts[index])*1000,2)
   except (ValueError,IndexError):return None
  ok=result.returncode==0 and status in accepted
  reason="pass" if ok else (f"http_{status}" if status else (result.stderr.strip()[-240:] or f"curl_exit_{result.returncode}"))
  return {"ok":ok,"status":status,"reason":reason,"proxy_connect_ms":milliseconds(1),"tls_handshake_ms":milliseconds(2),"total_ms":milliseconds(3)}
 except subprocess.TimeoutExpired:return {"ok":False,"status":0,"reason":"timeout"}
 except Exception as exc:return {"ok":False,"status":0,"reason":str(exc)[:240]}

MIHOMO_FAILURE_CATEGORIES = {
 "mihomo_process_start_error", "mihomo_process_exited",
 "mihomo_proxy_port_not_ready", "mihomo_probe_timeout",
 "mihomo_probe_http_error",
}

def classify_mihomo_failure(process_started, return_code, port_ready, curl_returncode=None, http_status=0, timed_out=False, stderr=""):
 if not process_started:
  return {"category":"mihomo_process_start_error","subreason":"popen_failed"}
 if return_code is not None:
  return {"category":"mihomo_process_exited","subreason":"process_exit"}
 if not port_ready:
  return {"category":"mihomo_proxy_port_not_ready","subreason":"listener_missing"}
 if timed_out or curl_returncode == 28:
  return {"category":"mihomo_probe_timeout","subreason":"probe_deadline","probe_error_category":"timeout"}
 if curl_returncode not in (None,0):
  return {"category":"mihomo_probe_http_error","subreason":"node_connection_failed" if re.search(r"connect|proxy|tunnel|reset|refused",stderr,re.I) else "curl_error"}
 return {"category":"mihomo_probe_http_error","subreason":f"unexpected_http_status_{http_status}"}

def redact_mihomo_log(raw):
 text=raw.decode("utf-8","replace") if isinstance(raw,bytes) else str(raw)
 text=re.sub(r"(?i)\b(uuid|user|username|password|passwd|token|authorization|secret)(\s*[:=]\s*)\S+",r"\1\2[REDACTED]",text)
 text=re.sub(r"(?i)\b(server|host|address)(\s*[:=]\s*)[^\s,]+",r"\1\2[ENDPOINT_REDACTED]",text)
 text=re.sub(r"(?i)(?:vless|vmess|trojan|ss|socks5?)://\S+","[PROXY_URI_REDACTED]",text)
 text=re.sub(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}\b","[UUID_REDACTED]",text)
 text=re.sub(r"\b(?:\d{1,3}\.){3}\d{1,3}\b","[IP_REDACTED]",text)
 text=re.sub(r"\b(?:[0-9a-fA-F]{1,4}:){2,}[0-9a-fA-F:]+\b","[IPV6_REDACTED]",text)
 text=re.sub(r"\b(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}\b","[HOST_REDACTED]",text)
 return text[-50000:]

def parse_curl_metrics(raw):
 parts=str(raw or "").strip().split("|")
 if len(parts)!=7:return {}
 keys=("http_status","remote_ip","time_namelookup_s","time_connect_s","time_appconnect_s","time_starttransfer_s","time_total_s")
 out={}
 for key,value in zip(keys,parts):
  if key=="remote_ip":
   out[key]=redact_mihomo_log(value)[:80] if value else ""
  elif key=="http_status":
   try:out[key]=int(value)
   except (ValueError,TypeError):out[key]=0
  else:
   try:out[key]=round(float(value),3)
   except (ValueError,TypeError):out[key]=None
 return out

def classify_curl_error(stderr):
 text=str(stderr or "")
 if re.search(r"unexpected eof while reading|tls connect error.*eof",text,re.I):
  return {"upstream_error":"upstream_tls_unexpected_eof"}
 return {}


def classify_mihomo_log(raw):
 text=raw.decode("utf-8","replace") if isinstance(raw,bytes) else str(raw)
 evidence=[]
 for match in re.finditer(r"failed to dial WebSocket: unexpected status: (\d{3})",text,re.I):
  evidence.append(f"websocket_handshake_http_{match.group(1)}")
 for match in re.finditer(r"connect error: unexpected status: (\d{3})",text,re.I):
  evidence.append(f"upstream_connect_http_{match.group(1)}")
 if re.search(r"remote error: tls: handshake failure",text,re.I):
  evidence.append("upstream_tls_handshake_failure")
 elif re.search(r"remote error: tls:",text,re.I):
  evidence.append("upstream_tls_error")
 if not evidence:
  return {}
 unique=list(dict.fromkeys(evidence))
 return {"upstream_error":unique[0] if len(unique)==1 else "|".join(unique),
         "upstream_errors":unique}

def probe_one(candidate,mihomo,work_dir,port,timeout,bootstrap=False,diagnostics_dir=None):
 config_path=work_dir/"probe.yaml"; log_path=work_dir/"mihomo.log"
 proxy=dict(candidate["proxy"]); proxy["name"]="candidate"
 config_path.write_text(yaml.safe_dump(build_config(proxy,port,"info"),allow_unicode=True,sort_keys=False),encoding="utf-8")
 process=None; diagnostic={"category":None,"subreason":None,"return_code":None,"port_ready":False,"curl_returncode":None,"http_status":0,"elapsed_ms":0,"curl_attempts":[]}
 started=time.monotonic(); process_started=False; last_check=None; timed_out=False; ready=False
 try:
  with log_path.open("wb") as log:
   try:
    process=subprocess.Popen([str(mihomo),"-d",str(work_dir),"-f",str(config_path)],stdout=log,stderr=subprocess.STDOUT)
    process_started=True
   except Exception as exc:
    diagnostic.update(classify_mihomo_failure(False,None,False),error_type=type(exc).__name__)
    failed={name:{"ok":False,"status":0,"reason":diagnostic["category"]} for name,_,_ in APP_PROBES}
    return {"apps":failed,"exit_stability":{"status":"unknown","stable":False,"reason":diagnostic["category"]},"mihomo_diagnostic":diagnostic}
   if process_started:
    proxy_url=f"http://127.0.0.1:{port}"; deadline=time.monotonic()+15
    while time.monotonic()<deadline:
     return_code=process.poll()
     if return_code is not None:
      diagnostic["return_code"]=return_code
      break
     try:
      with socket.create_connection(("127.0.0.1",port),timeout=.2):
       diagnostic["port_ready"]=True
     except OSError:
      pass
     try:
      writeout="%{http_code}|%{remote_ip}|%{time_namelookup}|%{time_connect}|%{time_appconnect}|%{time_starttransfer}|%{time_total}"
      last_check=subprocess.run(["curl","-sS","--max-time","5","-x",proxy_url,"-o",os.devnull,"-w",writeout,"https://www.google.com/generate_204"],capture_output=True,text=True,timeout=5.5)
      metrics=parse_curl_metrics(last_check.stdout)
      status=metrics.get("http_status",0)
      stderr=redact_mihomo_log(last_check.stderr or "")[:500]
      attempt={"returncode":last_check.returncode,"stderr":stderr,**metrics}
      diagnostic["curl_attempts"].append(attempt)
      diagnostic.update({"curl_returncode":last_check.returncode,"http_status":status,"curl_stderr":stderr,"curl_metrics":metrics})
      if last_check.returncode==0 and status in (204,200,301,302):
       ready=True
       break
     except subprocess.TimeoutExpired as exc:
      timed_out=True
      stderr=redact_mihomo_log(exc.stderr or "")[:500]
      attempt={"returncode":None,"subprocess_timeout":True,"stderr":stderr}
      diagnostic["curl_attempts"].append(attempt)
      diagnostic.update({"curl_subprocess_timeout":True,"curl_stderr":stderr})
      if len(diagnostic["curl_attempts"])>=1:
       diagnostic["curl_returncode"]=None
     time.sleep(.25)
    diagnostic["elapsed_ms"]=round((time.monotonic()-started)*1000)
    if not ready:
     stderr=last_check.stderr if last_check else ""
     failure=classify_mihomo_failure(True,process.poll(),diagnostic["port_ready"],diagnostic["curl_returncode"],diagnostic["http_status"],timed_out,stderr)
     diagnostic.update(failure,return_code=process.poll())
    if ready:
     diagnostic.update({"category":None,"subreason":"mihomo_ready","return_code":process.poll()})
    if not ready:
     failed={name:{"ok":False,"status":0,"reason":diagnostic["category"]} for name,_,_ in APP_PROBES}
     return {"apps":failed,"exit_stability":{"status":"unknown","stable":False,"reason":diagnostic["category"]},"mihomo_diagnostic":diagnostic}
   if bootstrap:
    try:first=lookup_exit_identity(proxy_url,timeout)
    except Exception as exc:first={"lookup_error":str(exc)[:180]}
    try:second=lookup_exit_identity(proxy_url,timeout)
    except Exception as exc:second={"lookup_error":str(exc)[:180]}
    return {"apps":{},"exit_stability":compare_exit_observations(first,second),"mihomo_diagnostic":diagnostic}
   try:first=lookup_exit_identity(proxy_url,timeout)
   except Exception as exc:first={"lookup_error":str(exc)[:180]}
   try:second=lookup_exit_identity(proxy_url,timeout)
   except Exception as exc:second={"lookup_error":str(exc)[:180]}
   stability=compare_exit_observations(first,second)
   if not stability["stable"]:
    return {"apps":{},"exit_stability":stability,"mihomo_diagnostic":diagnostic}
   # Only test apps after two matching egress identity observations.
   results={name:curl_probe(proxy_url,url,accepted,timeout) for name,url,accepted in APP_PROBES}
   try:third=lookup_exit_identity(proxy_url,timeout)
   except Exception as exc:third={"lookup_error":str(exc)[:180]}
   stability=compare_exit_observations(first,third)
   if stability["stable"]:
    binding={"exit_ip":stability["exit_ip"],"exit_country":stability["exit_country"]}
    for item in results.values():
     item["evidence_binding"]=binding;item["evidence_binding_status"]="bound"
   else:
    for item in results.values():
     item["evidence_binding_status"]="invalidated_exit_identity_unstable";item["ok"]=False;item["reason"]="exit_identity_unstable"
   return {"apps":results,"exit_stability":stability,"mihomo_diagnostic":diagnostic}
 finally:
  if process is not None and process.poll() is None:
   process.terminate()
   try:process.wait(timeout=3)
   except subprocess.TimeoutExpired:process.kill();process.wait(timeout=3)
  raw_log=log_path.read_bytes() if log_path.exists() else b""
  diagnostic.update(classify_mihomo_log(raw_log))
  diagnostic.update(classify_curl_error(diagnostic.get("curl_stderr")))
  if diagnostics_dir:
   target=Path(diagnostics_dir);target.mkdir(parents=True,exist_ok=True)
   safe_id=re.sub(r"[^a-zA-Z0-9_-]","",str(candidate.get("id","candidate")))[:16] or "candidate"
   (target/f"{safe_id}.mihomo.log").write_text(redact_mihomo_log(raw_log),encoding="utf-8")

def update_state(state,candidate,results,today):
 """Update streaks only when this run's app evidence belongs to a stable exit."""
 nodes=state.setdefault("nodes",{}); old=nodes.get(candidate["id"],{})
 stability=results.get("exit_stability") if isinstance(results,dict) and "exit_stability" in results else None
 apps=results.get("apps",{}) if stability is not None else results
 if stability is not None and not stability.get("stable"):
  status="rotating" if stability.get("status")=="rotating" else "exit_identity_unknown"
  streak=0
  record_apps={}
  identity=stability.get("second") or {}
 else:
  identity=stability or {}
  old_ip=old.get("exit_ip");old_country=old.get("exit_country")
  legacy_identity=stability is not None and bool(old) and not old_ip
  changed=bool(old_ip and identity.get("exit_ip") and old_ip!=identity.get("exit_ip")) or bool(old_country and identity.get("exit_country") and old_country!=identity.get("exit_country"))
  if changed:
   status="identity_changed";streak=0;record_apps={}
  else:
   passed=bool(apps) and all(item.get("ok") is True for item in apps.values())
   previous_date=None if legacy_identity else old.get("last_test_date")
   previous_streak=0 if legacy_identity else int(old.get("pass_streak",0) or 0)
   if passed:
    if previous_date==today.isoformat():streak=max(1,previous_streak)
    elif previous_date:
     try:gap=(today-dt.date.fromisoformat(previous_date)).days
     except ValueError:gap=99
     streak=previous_streak+1 if gap==1 else 1
    else:streak=1
    status="formal" if streak>=int(state.get("required_consecutive_days",3)) else "provisional"
   else:streak=0;status="rejected"
   record_apps=apps
 node_key=candidate.get("node_id",candidate["id"])
 nodes[node_key]={"node_id":node_key,"endpoint_id":candidate.get("endpoint_id"),"country":candidate["country"],"protocol":candidate["protocol"],"name":candidate["name"],"status":status,"pass_streak":streak,"last_test_date":today.isoformat(),"last_test_at":utc_now().isoformat(),"app_results":record_apps,
  "exit_ip":identity.get("exit_ip"),"exit_country":identity.get("exit_country"),"exit_country_name":identity.get("exit_country_name"),"exit_asn":identity.get("exit_asn"),"exit_stability":stability.get("status") if stability else "legacy_unverified","uri":candidate.get("uri"),"carryover_seed":bool(old.get("carryover_seed") or old.get("status")=="bootstrap_observed")}
 return status,streak

def make_profile(proxies):
 names=[p["name"] for p in proxies]
 group={"name":"Proxy","type":"select","proxies":names+["DIRECT"]} if names else {"name":"Proxy","type":"select","proxies":["DIRECT"]}
 return {"mixed-port":7890,"allow-lan":False,"mode":"rule","log-level":"warning","ipv6":False,"proxies":proxies,"proxy-groups":[group],"rules":["MATCH,Proxy"] if names else ["MATCH,DIRECT"]}
def write_profile(path,proxies):path.write_text(yaml.safe_dump(make_profile(proxies),allow_unicode=True,sort_keys=False),encoding="utf-8")

def region_distribution(rows):
 counts=Counter(region_name(row.get("exit_country") or "UNK") for row in rows if row.get("exit_country"))
 total=sum(counts.values())
 return {region:{"count":counts.get(region,0),"share":round(counts.get(region,0)/total,4) if total else 0.0} for region in ("US","Europe","Asia","Other")}

def choose_region_policy(allowed_regions,formal_nodes):
 allowed={x.strip() for x in allowed_regions.split(",") if x.strip()}
 valid={"US","Europe","Asia","Other"}
 invalid=allowed-valid
 if invalid: raise ValueError("invalid allowed regions: "+", ".join(sorted(invalid)))
 explicit=bool(allowed)
 counts=Counter(region_name(r["exit_country"]) for r in formal_nodes if r.get("exit_country"))
 if not allowed and counts:
  highest=max(counts.values())
  allowed={region for region,count in counts.items() if count==highest}
 return allowed,explicit,not bool(allowed)

def main():
 started_monotonic=time.monotonic()
 parser=argparse.ArgumentParser()
 parser.add_argument("--input",default="sub/high_quality_nodes.txt");parser.add_argument("--state",default="state/cloud_robot_state.json")
 parser.add_argument("--formal-yaml",default="test_nodes.yaml");parser.add_argument("--provisional-yaml",default="test_nodes_provisional.yaml")
 parser.add_argument("--formal-uris",default="test_nodes.txt");parser.add_argument("--provisional-uris",default="test_nodes_provisional.txt")
 parser.add_argument("--report",default="cloud_robot_report.json");parser.add_argument("--mihomo",default="./mihomo")
 parser.add_argument("--max-candidates",type=int,default=20);parser.add_argument("--required-days",type=int,default=3)
 parser.add_argument("--timeout",type=int,default=10);parser.add_argument("--port",type=int,default=17890);parser.add_argument("--diagnostic-log-dir",default="")
 parser.add_argument("--allowed-regions",default=os.getenv("SMARTSUB_ALLOWED_REGIONS","US"),help="comma-separated measured egress regions: US,Europe,Asia,Other")
 parser.add_argument("--carryover-input",default="test_nodes_raw_candidates.txt",help="previous raw candidate URIs used to restore historical seed nodes")
 args=parser.parse_args()
 input_path=Path(args.input)
 if not input_path.is_file() or not input_path.stat().st_size:raise SystemExit("Candidate input missing or empty; refusing to publish.")
 mihomo=Path(args.mihomo).resolve()
 if not mihomo.is_file():raise SystemExit(f"Mihomo binary not found: {mihomo}")
 current_candidates,parse_errors=read_candidates(input_path,args.max_candidates)
 if not current_candidates:raise SystemExit("No supported candidates parsed; refusing to publish.")
 state_path=Path(args.state);state_path.parent.mkdir(parents=True,exist_ok=True)
 state=json.loads(state_path.read_text(encoding="utf-8")) if state_path.exists() else {"schema_version":3,"nodes":{}}
 if not isinstance(state,dict) or not isinstance(state.get("nodes",{}),dict):raise SystemExit("State file schema invalid; refusing to overwrite it.")
 state.setdefault("nodes",{})
 carryover_path=Path(args.carryover_input)
 carryover_candidates,_=read_candidates(carryover_path,10000) if carryover_path.is_file() and carryover_path.stat().st_size else ([],[])
 historical_candidates=read_historical_seed_candidates(state)
 carryover_candidates.extend(historical_candidates)
 candidates,carryover_seed_count,carryover_seed_missing=merge_carryover_candidates(current_candidates,carryover_candidates,state)
 carryover_active_streak_count=0
 for record in state["nodes"].values():
  if isinstance(record,dict):
   try:
    if int(record.get("pass_streak",0) or 0)>0:
     carryover_active_streak_count+=1
   except (TypeError,ValueError):
    pass
 print(f"carryover_history_recovered={len(historical_candidates)}; active_streak_nodes={carryover_active_streak_count}; missing_seed_uris={len(carryover_seed_missing)}")
 if not candidates:raise SystemExit("No current or carryover candidates parsed; refusing to publish.")
 # Never carry legacy application evidence or streaks into the new exit-identity model.
 for key,record in state["nodes"].items():
  if isinstance(record,dict) and not record.get("exit_ip"):
   record["pass_streak"]=0;record["app_results"]={}
   record["identity_migration_status"]="awaiting_measured_exit"
 state["schema_version"]=3;state["required_consecutive_days"]=args.required_days
 formal_baseline=[r for r in state["nodes"].values() if isinstance(r,dict) and r.get("status")=="formal" and r.get("exit_ip") and r.get("exit_country")]
 allowed,explicit_regions,bootstrap=choose_region_policy(args.allowed_regions,formal_baseline)
 today=utc_date();formal=[];provisional=[];rejected=[];detail=[];stable_rows=[]
 rotating_count=0;unknown_count=0;exit_change_reset_count=0
 with tempfile.TemporaryDirectory(prefix="smartsub-robot-") as temp:
  base=Path(temp)
  for index,candidate in enumerate(candidates):
   work=base/f"node-{index}";work.mkdir()
   results=probe_one(candidate,mihomo,work,args.port+index,args.timeout,bootstrap=bootstrap,diagnostics_dir=args.diagnostic_log_dir or None)
   stability=results.get("exit_stability",{})
   if stability.get("stable"):
    stable_rows.append({"id":candidate["id"],"exit_ip":stability.get("exit_ip"),"exit_country":stability.get("exit_country"),"exit_country_name":stability.get("exit_country_name"),"exit_asn":stability.get("exit_asn")})
   elif stability.get("status")=="rotating":rotating_count+=1
   else:unknown_count+=1
   if bootstrap:
    identity=stability.get("second") or {}
    old=state["nodes"].get(candidate["id"],{})
    state["nodes"][candidate["id"]]={"node_id":candidate["id"],"endpoint_id":candidate.get("endpoint_id"),"country":candidate["country"],"protocol":candidate["protocol"],"name":candidate["name"],"status":"bootstrap_observed" if stability.get("stable") else stability.get("status","unknown"),"pass_streak":0,"last_test_date":today.isoformat(),"last_test_at":utc_now().isoformat(),"app_results":{},"exit_ip":identity.get("exit_ip"),"exit_country":identity.get("exit_country"),"exit_country_name":identity.get("exit_country_name"),"exit_asn":identity.get("exit_asn"),"exit_stability":stability.get("status","unknown"),"uri":candidate.get("uri"),"carryover_seed":True}
    status=state["nodes"][candidate["id"]]["status"];streak=0
   else:
    status,streak=update_state(state,candidate,results,today)
    if status=="identity_changed":exit_change_reset_count+=1
    if status in ("formal","provisional") and stability.get("stable") and region_name(stability.get("exit_country")) in allowed:
     proxy=dict(candidate["proxy"]);proxy["name"]=candidate["name"]
     (formal if status=="formal" else provisional).append((candidate,proxy))
    else:
     if status in ("formal","provisional") and stability.get("stable") and region_name(stability.get("exit_country")) not in allowed:
      status="region_excluded"
      state["nodes"][candidate["id"]]["status"]="region_excluded"
     rejected.append(candidate)
   detail.append({"id":candidate["id"],"node_id":candidate["id"],"endpoint_id":candidate.get("endpoint_id"),"candidate_country_hint":candidate["country"],"protocol":candidate["protocol"],"status":status,"pass_streak":streak,"exit_stability":stability,"exit_ip":stability.get("exit_ip"),"exit_country":stability.get("exit_country"),"exit_country_name":stability.get("exit_country_name"),"exit_asn":stability.get("exit_asn"),"app_results":results.get("apps",{}),"mihomo_diagnostic":results.get("mihomo_diagnostic",{})})
   print(f"[{index+1}/{len(candidates)}] {candidate['protocol']} egress={stability.get('exit_country') or '?'} stability={stability.get('status')} -> {status} (streak={streak})")
 current_ids={candidate["id"] for candidate in candidates}
 for node_id,record in state["nodes"].items():
  if isinstance(record,dict) and record.get("status")=="formal" and node_id not in current_ids:
   record["status"]="not_seen_this_run";record["pass_streak"]=0;record["app_results"]={}
 cutoff=today-dt.timedelta(days=30)
 for node_id,record in list(state["nodes"].items()):
  try:
   if dt.date.fromisoformat(record.get("last_test_date","1970-01-01"))<cutoff:del state["nodes"][node_id]
  except Exception:del state["nodes"][node_id]
 # Bootstrap is report-only: keep the formal pool empty until the owner confirms regions.
 if bootstrap:formal=[];provisional=[]
 write_profile(Path(args.formal_yaml),[p for _,p in formal]);write_profile(Path(args.provisional_yaml),[p for _,p in provisional])
 Path(args.formal_uris).write_text("".join(c["uri"]+"\n" for c,_ in formal),encoding="utf-8")
 Path(args.provisional_uris).write_text("".join(c["uri"]+"\n" for c,_ in provisional),encoding="utf-8")
 state_path.write_text(json.dumps(state,ensure_ascii=False,indent=2)+"\n",encoding="utf-8")
 region_rows=[{"exit_country":r["exit_country"]} for r in stable_rows]
 countries=Counter(r["exit_country"] for r in stable_rows if r.get("exit_country"))
 diagnostic_counts=Counter(row.get("mihomo_diagnostic",{}).get("category") for row in detail if row.get("mihomo_diagnostic",{}).get("category"))
 upstream_error_counts=Counter(row.get("mihomo_diagnostic",{}).get("upstream_error") for row in detail if row.get("mihomo_diagnostic",{}).get("upstream_error"))
 report={"schema_version":2,"run_id":current_run_id(),"generated_at":utc_now().isoformat(),"policy":{"required_consecutive_days":args.required_days,"apps":[name for name,_,_ in APP_PROBES],"max_candidates_per_run":args.max_candidates,"exit_observations_per_node":2,"region_source":"measured_exit_country","allowed_regions":sorted(allowed),"region_policy":"awaiting_confirmation" if bootstrap else ("explicit" if explicit_regions else "previous_formal_majority"),"bootstrap_report_only":bootstrap},"runtime":{"elapsed_seconds":round(time.monotonic()-started_monotonic,2),"elapsed_human":str(dt.timedelta(seconds=int(time.monotonic()-started_monotonic)))}, "summary":{"mihomo_failure_reasons":dict(sorted(diagnostic_counts.items())),"mihomo_upstream_errors":dict(sorted(upstream_error_counts.items())),"candidates_tested":len(candidates),"candidates_selected":len(candidates),"carryover_seed_count":carryover_seed_count,"carryover_seed_missing_uri_count":len(carryover_seed_missing),"carryover_history_recovered_count":len(historical_candidates),"carryover_active_streak_count":carryover_active_streak_count,"formal":len(formal),"provisional":len(provisional),"rejected":len(rejected),"parse_errors":len(parse_errors),"stable_nodes":len(stable_rows),"rotating_rejected":rotating_count,"exit_identity_unknown":unknown_count,"exit_change_reset_count":exit_change_reset_count,"region_distribution":region_distribution(region_rows),"country_distribution":dict(sorted(countries.items())),"status":"awaiting_region_confirmation" if bootstrap else "completed"},"formal_nodes":[{"name":c["name"],"exit_ip":state["nodes"].get(c["id"],{}).get("exit_ip"),"exit_country":state["nodes"].get(c["id"],{}).get("exit_country"),"exit_country_name":state["nodes"].get(c["id"],{}).get("exit_country_name"),"exit_asn":state["nodes"].get(c["id"],{}).get("exit_asn"),"exit_stability":state["nodes"].get(c["id"],{}).get("exit_stability")} for c,_ in formal],"results":detail,"parse_errors":parse_errors[:100]}
 Path(args.report).write_text(json.dumps(report,ensure_ascii=False,indent=2)+"\n",encoding="utf-8")
 print(json.dumps(report["summary"],ensure_ascii=False));return 0
if __name__=="__main__":raise SystemExit(main())
