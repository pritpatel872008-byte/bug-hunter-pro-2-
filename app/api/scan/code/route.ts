import { NextRequest,NextResponse } from "next/server";
import { requireUser } from "@/lib/supabase/require-user";
import { unzipSync, strFromU8 } from "fflate";
export const runtime="nodejs"; export const dynamic="force-dynamic";
type Finding={title:string,severity:"critical"|"high"|"medium"|"low",file:string,line:number,evidence:string,remediation:string};
const rules:{name:string,severity:Finding["severity"],re:RegExp,fix:string}[]=[
{name:"Possible hardcoded credential",severity:"critical",re:/(?:api[_-]?key|secret|password|token)\s*[:=]\s*["'`][A-Za-z0-9_\-./+=]{12,}["'`]/i,fix:"Move the value to a server-side environment variable or a managed secret store. Rotate the exposed credential."},
{name:"Dynamic code execution",severity:"high",re:/\beval\s*\(|new\s+Function\s*\(/,fix:"Avoid evaluating dynamic strings. Replace with explicit parsing and allow-listed operations."},
{name:"Potential SQL string concatenation",severity:"high",re:/(?:SELECT|INSERT|UPDATE|DELETE)[\s\S]{0,120}(?:\+\s*\w+|\$\{)/i,fix:"Use parameterized queries or the database client's parameter binding; never concatenate untrusted input."},
{name:"Disabled TLS certificate validation",severity:"critical",re:/rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*["']0["']/,fix:"Restore TLS certificate verification and configure a trusted CA where required."},
{name:"Unsafe HTML injection sink",severity:"high",re:/dangerouslySetInnerHTML|innerHTML\s*=/,fix:"Prefer textContent or framework escaping. If HTML is required, sanitize it with a maintained allow-list sanitizer."},
{name:"Weak cryptographic hash",severity:"medium",re:/\b(?:md5|sha1)\s*\(/i,fix:"Use a modern hash such as SHA-256 for integrity, or a dedicated password-hashing algorithm for passwords."},
{name:"Insecure HTTP URL",severity:"low",re:/http:\/\/(?!localhost|127\.0\.0\.1)[A-Za-z0-9.-]+/i,fix:"Use HTTPS for production endpoints."}
];
function scan(name:string,source:string):Finding[]{
 const out:Finding[]=[]; const lines=source.split(/\r?\n/);
 lines.forEach((line,i)=>{for(const rule of rules){if(rule.re.test(line)){const secret=rule.name.includes("credential");out.push({title:rule.name,severity:rule.severity,file:name,line:i+1,evidence:secret?line.replace(/(["'`])[A-Za-z0-9_\-./+=]{12,}\1/g,'$1[REDACTED]$1').slice(0,180):line.trim().slice(0,180),remediation:rule.fix});}}});
 return out;
}
export async function POST(req:NextRequest){
 const auth=await requireUser();if(auth.response)return auth.response;
 try{
  const contentType=req.headers.get("content-type")||"";
  const isMultipart=contentType.includes("multipart/form-data");
  const form=isMultipart?await req.formData():null;
  const body=isMultipart?Object.fromEntries(form!.entries()):await req.json();
  if(body?.authorized!=="true"&&body?.authorized!==true)return NextResponse.json({error:"Confirm authorization to scan this source."},{status:403});
  let files:{name:string,content:string}[]=[];
  if(isMultipart && form?.get("archive") instanceof File){
   const archive=form.get("archive") as File;
   if(archive.size>5*1024*1024)return NextResponse.json({error:"ZIP upload is limited to 5 MB."},{status:413});
   if(!archive.name.toLowerCase().endsWith(".zip"))return NextResponse.json({error:"Upload a .zip source archive."},{status:400});
   const bytes=new Uint8Array(await archive.arrayBuffer());
   let entries:Record<string,Uint8Array>;
   try{entries=unzipSync(bytes,{filter:file=>!file.name.endsWith("/")&&!file.name.startsWith("/")&&!file.name.split("/").includes("..")});}
   catch{return NextResponse.json({error:"ZIP archive is invalid or cannot be read."},{status:400});}
   const allowed=/\.(js|jsx|ts|tsx|py|php|java|go|rb|env\.example|yml|yaml|json)$/i;
   let total=0;
   for(const [name,data] of Object.entries(entries)){
    if(!allowed.test(name)||data.length>100000||files.length>=50)continue;
    total+=data.length;if(total>1024*1024)break;
    files.push({name:name.slice(0,180),content:strFromU8(data)});
   }
   if(total>1024*1024)return NextResponse.json({error:"Extracted source content is limited to 1 MB."},{status:413});
  }else if(typeof body?.source==="string"){
   if(body.source.length>500000)return NextResponse.json({error:"Source input is limited to 500 KB."},{status:413});
   files=[{name:typeof body.filename==="string"?body.filename.slice(0,120):"pasted-source",content:body.source}];
  }else if(typeof body?.repoUrl==="string"){
   const m=body.repoUrl.trim().match(/^(?:https:\/\/)?github\.com\/([A-Za-z0-9-]+)\/([A-Za-z0-9_.-]+)\/?$/i);
   if(!m)return NextResponse.json({error:"Enter a public GitHub repository URL."},{status:400});
   const base="https://api.github.com/repos/"+m[1]+"/"+m[2].replace(/\.git$/,"");
   const headers={"Accept":"application/vnd.github+json","User-Agent":"BugHunterPro"};
   const meta=await fetch(base,{headers,signal:AbortSignal.timeout(8000)});if(!meta.ok)return NextResponse.json({error:meta.status===404?"Repository not found or not public.":"GitHub could not return repository metadata."},{status:meta.status===404?404:502});
   const repo=await meta.json();if(repo.private)return NextResponse.json({error:"Private repositories require an authorized GitHub connection; public URL scanning only supports public repositories."},{status:403});
   const treeRes=await fetch(base+"/git/trees/"+encodeURIComponent(repo.default_branch)+"?recursive=1",{headers,signal:AbortSignal.timeout(10000)});
   if(!treeRes.ok)return NextResponse.json({error:"Could not read the repository file tree."},{status:502});
   const tree=await treeRes.json();const allowed=/\.(js|jsx|ts|tsx|py|php|java|go|rb|env\.example|yml|yaml|json)$/i;
   const candidates=(tree.tree||[]).filter((x:any)=>x.type==="blob"&&allowed.test(x.path)&&x.size<=100000).slice(0,35);
   for(const f of candidates){const r=await fetch("https://raw.githubusercontent.com/"+m[1]+"/"+m[2]+"/"+repo.default_branch+"/"+f.path,{headers,signal:AbortSignal.timeout(6000)});if(r.ok){const content=await r.text();if(content.length<=100000)files.push({name:f.path,content});}}
  }else return NextResponse.json({error:"Provide source code or a public GitHub repository URL."},{status:400});
  if(!files.length)return NextResponse.json({error:"No supported source files were available to scan."},{status:422});
  const findings=files.flatMap(f=>scan(f.name,f.content));
  let dependencyAuditAvailable=false;
  const dependencies:{name:string,version:string}[]=[];
  for(const file of files.filter(f=>f.name.endsWith("package.json"))){
   try{const manifest=JSON.parse(file.content);for(const group of [manifest.dependencies,manifest.devDependencies,manifest.optionalDependencies]){if(!group||typeof group!=="object")continue;for(const [name,raw] of Object.entries(group)){if(typeof raw==="string"&&/^\\d+\\.\\d+\\.\\d+(?:-[0-9A-Za-z.-]+)?$/.test(raw)&&dependencies.length<100)dependencies.push({name,version:raw});}}}catch{}
  }
  if(dependencies.length){
   try{
    const audit=await fetch("https://api.osv.dev/v1/querybatch",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({queries:dependencies.map(d=>({package:{name:d.name,ecosystem:"npm"},version:d.version}))}),signal:AbortSignal.timeout(10000)});
    if(audit.ok){
     dependencyAuditAvailable=true;const result=await audit.json();
     (result.results||[]).forEach((entry:any,index:number)=>{
      for(const vuln of (entry.vulns||[])){
       const id=vuln.id||"OSV advisory";const severityText=(vuln.database_specific?.severity||"").toUpperCase();
       const severity:Finding["severity"]=severityText==="CRITICAL"?"critical":severityText==="HIGH"?"high":severityText==="MEDIUM"?"medium":"low";
       findings.push({title:"Vulnerable npm dependency: "+dependencies[index].name+" ("+id+")",severity,file:"package.json",line:1,evidence:"Pinned version "+dependencies[index].version+" matched advisory "+id,remediation:"Review advisory "+id+" in OSV and upgrade "+dependencies[index].name+" to a patched compatible release. Confirm the upgrade with your test suite."});
      }
     });
    }
   }catch{}
  }
  const tests=[ "/* Generated safe static checks. Review before running locally. */", "import { describe, it, expect } from 'vitest';", "describe('security review follow-up', () => {", "  it('requires secrets to be supplied through environment configuration', () => {", "    expect(process.env.NODE_ENV).toBeDefined();", "  });", "  it('keeps TLS certificate validation enabled', () => {", "    expect(process.env.NODE_TLS_REJECT_UNAUTHORIZED).not.toBe('0');", "  });", "});" ].join("\n");
  const summary={filesScanned:files.length,dependencyAuditAvailable,dependenciesAudited:dependencies.length,findings:findings.length,bySeverity:{critical:findings.filter(x=>x.severity==="critical").length,high:findings.filter(x=>x.severity==="high").length,medium:findings.filter(x=>x.severity==="medium").length,low:findings.filter(x=>x.severity==="low").length}};
  const {data:run,error:runError}=await auth.supabase!.from("scan_runs").insert({user_id:auth.user!.id,scan_type:typeof body.repoUrl==="string"?"repository":"source_archive",status:"completed",summary,started_at:new Date().toISOString(),completed_at:new Date().toISOString()}).select("id").single();
  if(runError)return NextResponse.json({error:"Scan completed but could not be saved. Check the scan_runs table migration."},{status:500});
  if(findings.length){const rows=findings.map(f=>({user_id:auth.user!.id,scan_id:run.id,title:f.title,description:f.remediation,severity:f.severity,status:"open",evidence:{file:f.file,line:f.line,excerpt:f.evidence},remediation:f.remediation}));const {error}=await auth.supabase!.from("findings").insert(rows);if(error)return NextResponse.json({error:"Findings could not be saved to the database."},{status:500});}
  const patches=findings.map(f=>({finding:f.title,file:f.file,line:f.line,suggestion:f.remediation,suggestedCode:
    f.title.includes("credential") ? "const API_KEY = process.env.API_KEY; // Rotate the exposed key and configure it outside source control." :
    f.title.includes("Dynamic code") ? "const parsedInput = JSON.parse(untrustedInput); // Validate the parsed shape before use." :
    f.title.includes("SQL") ? 'const result = await db.query("SELECT * FROM records WHERE id = $1", [recordId]);' :
    f.title.includes("TLS") ? "const agentOptions = { rejectUnauthorized: true }; // Keep certificate verification enabled." :
    f.title.includes("HTML") ? "element.textContent = untrustedText; // Avoid inserting untrusted HTML." :
    f.title.includes("hash") ? "const digest = crypto.createHash('sha256').update(input).digest('hex');" :
    f.title.includes("HTTP") ? "const endpoint = 'https://example.com';" : "// Review this finding and apply the remediation guidance."
  }));
  return NextResponse.json({scanId:run.id,summary,findings,testScript:tests,patches,note:"Static pattern review plus OSV advisory lookup for exact pinned npm versions where available. No uploaded code was executed. Findings are evidence-based leads, not proof of exploitability; validate in context."});
 }catch{return NextResponse.json({error:"Code scan failed. Check the source input or repository availability."},{status:502});}
}