import { createClient } from "@/lib/supabase/server";
import { NextResponse } from "next/server";

export async function requireUser() {
  const supabase = await createClient();
  const { data, error } = await supabase.auth.getUser();
  if (error || !data.user) {
    return { user: null, supabase: null, response: NextResponse.json({ error: "Sign in is required to use scanning tools." }, { status: 401 }) };
  }

  const { data: access, error: accessError } = await supabase
    .from("workspace_access")
    .select("status")
    .eq("user_id", data.user.id)
    .maybeSingle();

  if (accessError || access?.status !== "approved") {
    return { user: null, supabase: null, response: NextResponse.json({ error: "Workspace access is pending administrator approval." }, { status: 403 }) };
  }

  return { user: data.user, supabase, response: null };
}
