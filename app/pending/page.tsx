"use client";

import { useState } from "react";
import { useRouter } from "next/navigation";
import { createClient } from "@/lib/supabase/client";
import { ShieldCheck, LogOut, Clock3 } from "lucide-react";

export default function PendingPage() {
  const router = useRouter();
  const [busy,setBusy] = useState(false);
  async function signOut() {
    setBusy(true);
    const supabase = createClient();
    await supabase.auth.signOut();
    router.replace("/login");
    router.refresh();
  }
  return <main className="auth-shell"><div className="auth-card"><div className="auth-brand"><span><ShieldCheck size={21}/></span><b>BUG HUNTER <i>PRO</i></b></div><div className="auth-eyebrow"><Clock3 size={13}/> ACCESS REVIEW</div><h1>Approval pending.</h1><p className="auth-subtitle">Your email is verified, but an administrator must approve your workspace access before you can use the dashboard or scanning tools.</p><div className="auth-message">Your account is not yet authorized to run assessments. Please contact your workspace administrator.</div><button className="auth-submit" onClick={signOut} disabled={busy}>{busy ? "Signing out..." : "Sign out"} <LogOut size={16}/></button></div></main>;
}
