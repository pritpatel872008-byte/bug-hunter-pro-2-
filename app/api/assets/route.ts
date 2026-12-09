import { NextRequest, NextResponse } from "next/server";
import { requireUser } from "@/lib/supabase/require-user";
export const dynamic = "force-dynamic";
export async function GET() {
  const auth = await requireUser(); if (auth.response) return auth.response;
  const { data, error } = await auth.supabase!.from("assets").select("id,kind,target,label,created_at").order("created_at",{ascending:false});
  if (error) return NextResponse.json({error:"Could not load assets. Check the database migration."},{status:500});
  return NextResponse.json({assets:data || []},{headers:{"Cache-Control":"no-store"}});
}
export async function POST(req:NextRequest) {
  const auth = await requireUser(); if (auth.response) return auth.response;
  try {
    const body=await req.json(); const raw=typeof body?.target==="string"?body.target.trim():"";
    const kind=body?.kind==="repository"?"repository":"domain";
    if(body?.authorized!==true) return NextResponse.json({error:"Confirm that you own or are authorized to assess this asset."},{status:403});
    if(!raw || raw.length>2048) return NextResponse.json({error:"Enter a valid asset URL."},{status:400});
    let target=raw; let label=raw;
    if(kind==="repository"){
      const match=raw.match(/^(?:https:\/\/)?github\.com\/([A-Za-z0-9-]+)\/([A-Za-z0-9_.-]+)\/?$/i);
      if(!match) return NextResponse.json({error:"Enter a GitHub repository URL such as https://github.com/owner/repository."},{status:400});
      target="https://github.com/"+match[1]+"/"+match[2].replace(/\.git$/,""); label=match[2];
    } else {
      try { const u=new URL(/^https?:\/\//i.test(raw)?raw:"https://"+raw); if(!["http:","https:"].includes(u.protocol)||u.username||u.password) throw new Error(); target=u.origin; label=u.hostname; }
      catch { return NextResponse.json({error:"Enter a valid HTTP(S) domain or URL."},{status:400}); }
    }
    const {data,error}=await auth.supabase!.from("assets").upsert({user_id:auth.user!.id,kind,target,label},{onConflict:"user_id,kind,target"}).select("id,kind,target,label,created_at").single();
    if(error) return NextResponse.json({error:"Asset could not be saved. Verify the database schema and try again."},{status:500});
    return NextResponse.json({asset:data},{status:201});
  } catch { return NextResponse.json({error:"Invalid request."},{status:400}); }
}
export async function DELETE(req:NextRequest) {
 const auth=await requireUser(); if(auth.response)return auth.response;
 const id=new URL(req.url).searchParams.get("id"); if(!id)return NextResponse.json({error:"Asset id is required."},{status:400});
 const {error}=await auth.supabase!.from("assets").delete().eq("id",id).eq("user_id",auth.user!.id);
 if(error)return NextResponse.json({error:"Could not delete asset."},{status:500});
 return NextResponse.json({deleted:true});
}