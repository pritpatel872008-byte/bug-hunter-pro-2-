import {NextRequest,NextResponse} from "next/server";
import {requireUser} from "@/lib/supabase/require-user";
export const runtime="nodejs";
export const dynamic="force-dynamic";
const VT="https://www.virustotal.com/api/v3";
function configured(){return Boolean(process.env.VIRUSTOTAL_API_KEY)}
export async function POST(req:NextRequest){
 const auth=await requireUser();if(auth.response)return auth.response;
 if(!configured())return NextResponse.json({error:"Virus scanning is not configured yet. Add VIRUSTOTAL_API_KEY in Vercel Environment Variables; keep the key server-side."},{status:503});
 try{
  const type=req.headers.get("content-type")||"";
  const key=process.env.VIRUSTOTAL_API_KEY!;
  if(type.includes("multipart/form-data")){
   const form=await req.formData();const file=form.get("file");
   if(!(file instanceof File))return NextResponse.json({error:"Choose a file to scan."},{status:400});
   if(file.size===0||file.size>20*1024*1024)return NextResponse.json({error:"File size must be between 1 byte and 20 MB."},{status:413});
   const upload=new FormData();upload.append("file",file,file.name.replace(/[\\/]/g,"_"));
   const res=await fetch(VT+"/files",{method:"POST",headers:{"x-apikey":key},body:upload,signal:AbortSignal.timeout(30000)});
   const data=await res.json();if(!res.ok)return NextResponse.json({error:data?.error?.message||"Virus scanning provider rejected the file."},{status:res.status});
   return NextResponse.json({kind:"file",analysisId:data.data?.id,status:"queued",message:"File submitted to VirusTotal. Poll the analysis status to see vendor results. The file is sent to a third-party scanning service."},{headers:{"Cache-Control":"no-store"}});
  }
  const body=await req.json();const input=typeof body?.url==="string"?body.url.trim():"";
  if(!input||input.length>2048)return NextResponse.json({error:"Enter a valid URL."},{status:400});
  let url:URL;try{url=new URL(input)}catch{return NextResponse.json({error:"URL must include a valid http:// or https:// address."},{status:400})}
  if(!["http:","https:"].includes(url.protocol)||url.username||url.password)return NextResponse.json({error:"Only public HTTP/HTTPS URLs are supported."},{status:400});
  const form=new URLSearchParams({url:url.toString()});
  const res=await fetch(VT+"/urls",{method:"POST",headers:{"x-apikey":key,"content-type":"application/x-www-form-urlencoded"},body:form,signal:AbortSignal.timeout(20000)});
  const data=await res.json();if(!res.ok)return NextResponse.json({error:data?.error?.message||"Virus scanning provider rejected the URL."},{status:res.status});
  return NextResponse.json({kind:"url",analysisId:data.data?.id,status:"queued",url:url.toString(),message:"URL submitted to VirusTotal. Poll the analysis status to see vendor results."},{headers:{"Cache-Control":"no-store"}});
 }catch{return NextResponse.json({error:"Virus scan request failed. Check provider availability and try again."},{status:502})}
}
export async function GET(req:NextRequest){
 const auth=await requireUser();if(auth.response)return auth.response;
 if(!configured())return NextResponse.json({error:"VIRUSTOTAL_API_KEY is not configured."},{status:503});
 const id=req.nextUrl.searchParams.get("id")||"";
 if(!/^[A-Za-z0-9_-]{8,180}$/.test(id))return NextResponse.json({error:"Invalid analysis ID."},{status:400});
 try{
  const res=await fetch(VT+"/analyses/"+encodeURIComponent(id),{headers:{"x-apikey":process.env.VIRUSTOTAL_API_KEY!},signal:AbortSignal.timeout(15000),cache:"no-store"});
  const data=await res.json();if(!res.ok)return NextResponse.json({error:data?.error?.message||"Could not retrieve analysis."},{status:res.status});
  const a=data.data?.attributes||{};const stats=a.stats||{};
  return NextResponse.json({id,status:a.status||"queued",stats:{harmless:stats.harmless||0,undetected:stats.undetected||0,suspicious:stats.suspicious||0,malicious:stats.malicious||0,timeout:stats.timeout||0},vendors:a.results||{},completedAt:a.date?new Date(a.date*1000).toISOString():null},{headers:{"Cache-Control":"no-store"}});
 }catch{return NextResponse.json({error:"Could not retrieve the scan analysis."},{status:502})}
}