import {NextResponse} from "next/server";
import {requireUser} from "@/lib/supabase/require-user";
export const dynamic="force-dynamic";
export async function GET(){
 const auth=await requireUser();if(auth.response)return auth.response;
 const [s,f]=await Promise.all([
  auth.supabase!.from("scan_runs").select("id,scan_type,status,summary,created_at").order("created_at",{ascending:false}).limit(100),
  auth.supabase!.from("findings").select("id,title,description,severity,status,evidence,remediation,created_at").order("created_at",{ascending:false}).limit(250)
 ]);
 if(s.error||f.error)return NextResponse.json({error:"Could not load scan history. Verify the database schema."},{status:500});
 return NextResponse.json({scans:s.data||[],findings:f.data||[]},{headers:{"Cache-Control":"no-store"}});
}