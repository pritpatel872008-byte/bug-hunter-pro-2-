import {NextRequest,NextResponse} from "next/server";
import {requireUser} from "@/lib/supabase/require-user";
export const runtime="nodejs";
export const dynamic="force-dynamic";
const catalog:Record<number,{service:string,risk:string,recommendation:string}>={
21:{service:"FTP",risk:"High",recommendation:"Prefer SFTP or FTPS; disable anonymous access and restrict source IPs."},
22:{service:"SSH",risk:"Review",recommendation:"Use key-based authentication, disable password login where practical, and restrict administrative access."},
25:{service:"SMTP",risk:"Review",recommendation:"Require authenticated relay and TLS; prevent open-relay configuration."},
53:{service:"DNS",risk:"Review",recommendation:"Restrict recursion to trusted clients and review zone-transfer permissions."},
80:{service:"HTTP",risk:"Review",recommendation:"Redirect sensitive traffic to HTTPS and review security headers."},
110:{service:"POP3",risk:"High",recommendation:"Prefer POP3S or disable if not required."},
143:{service:"IMAP",risk:"Review",recommendation:"Require TLS and strong authentication; restrict access where possible."},
443:{service:"HTTPS",risk:"Review",recommendation:"Review TLS configuration, certificate validity, and HTTP security headers."},
445:{service:"SMB",risk:"High",recommendation:"Do not expose SMB directly to the public internet; restrict it to trusted networks."},
465:{service:"SMTPS",risk:"Review",recommendation:"Require modern TLS and authenticated mail submission."},
587:{service:"SMTP Submission",risk:"Review",recommendation:"Require authentication and TLS; restrict relay behavior."},
993:{service:"IMAPS",risk:"Review",recommendation:"Use modern TLS and strong authentication."},
995:{service:"POP3S",risk:"Review",recommendation:"Use modern TLS and strong authentication."},
1433:{service:"Microsoft SQL Server",risk:"High",recommendation:"Keep databases private; allow access only from application or admin networks."},
1521:{service:"Oracle Database",risk:"High",recommendation:"Keep database listeners private and restrict source addresses."},
3306:{service:"MySQL",risk:"High",recommendation:"Do not expose database access publicly; use private networking and least privilege."},
3389:{service:"RDP",risk:"High",recommendation:"Avoid direct internet exposure; use VPN or a managed zero-trust gateway and MFA."},
5432:{service:"PostgreSQL",risk:"High",recommendation:"Keep database access private and restrict allowed clients."},
5900:{service:"VNC",risk:"High",recommendation:"Do not expose VNC publicly; use a secure remote-access gateway."},
6379:{service:"Redis",risk:"High",recommendation:"Keep Redis private, enable authentication/ACLs, and restrict network access."},
8080:{service:"HTTP alternate",risk:"Review",recommendation:"Identify the application owner and apply HTTPS and security headers."},
8443:{service:"HTTPS alternate",risk:"Review",recommendation:"Review TLS, authentication, and administrative exposure."},
9200:{service:"Elasticsearch",risk:"High",recommendation:"Keep the search API private and require authentication and network restrictions."},
27017:{service:"MongoDB",risk:"High",recommendation:"Keep MongoDB private, enable authentication, and restrict network access."}
};
export async function POST(req:NextRequest){
 const auth=await requireUser();if(auth.response)return auth.response;
 try{
  const body=await req.json();
  if(body?.authorized!==true)return NextResponse.json({error:"Confirm authorization to analyze this host."},{status:403});
  if(typeof body.host!=="string"||body.host.length>253||!Array.isArray(body.ports)||body.ports.length>24)return NextResponse.json({error:"Invalid host or port list."},{status:400});
  const ports:number[]=[];
  for(const raw of body.ports as unknown[]){if(typeof raw==="number"&&Number.isInteger(raw)&&catalog[raw]&&!ports.includes(raw))ports.push(raw);}
  if(!ports.length)return NextResponse.json({error:"No supported open ports were supplied."},{status:400});
  const items=ports.sort((a,b)=>a-b).map(port=>({port,...catalog[port]}));
  return NextResponse.json({host:body.host,items,summary:items.length+" detected open service port(s) reviewed. High-risk exposure labels are prioritization guidance, not proof of a vulnerability.",checkedAt:new Date().toISOString(),method:"Read-only port/service metadata analysis"},{headers:{"Cache-Control":"no-store"}});
 }catch{return NextResponse.json({error:"Unable to analyze the supplied port results."},{status:400});}
}