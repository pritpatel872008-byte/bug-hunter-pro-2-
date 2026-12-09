import { createClient } from "@/lib/supabase/server";
import { NextResponse } from "next/server";

export async function requireUser() {
  const supabase = await createClient();
  const { data, error } = await supabase.auth.getUser();
  if (error || !data.user) {
    return { user: null, supabase: null, response: NextResponse.json({ error: "Sign in is required to use scanning tools." }, { status: 401 }) };
  }

  return { user: data.user, supabase, response: null };
}
