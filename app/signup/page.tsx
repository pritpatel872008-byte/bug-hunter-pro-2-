"use client";

import { useState } from "react";
import { useRouter } from "next/navigation";
import { createClient } from "@/lib/supabase/client";
import { Shield, UserPlus, ArrowRight } from "lucide-react";
import Link from "next/link";

export default function SignUpPage() {
  const router = useRouter();
  const [email,setEmail]=useState("");
  const [password,setPassword]=useState("");
  const [confirmPassword,setConfirmPassword]=useState("");
  const [busy,setBusy]=useState(false);
  const [message,setMessage]=useState("");
  const [error,setError]=useState("");

  async function signUp(e:React.FormEvent) {
    e.preventDefault(); setBusy(true); setError(""); setMessage("");
    if(password.length < 8) { setError("Use a password with at least 8 characters."); setBusy(false); return; }
    if(password !== confirmPassword) { setError("Passwords do not match."); setBusy(false); return; }
    try {
      const supabase=createClient();
      const emailRedirectTo = window.location.origin + "/auth/callback?next=/login";
      const { data, error } = await supabase.auth.signUp({
        email,
        password,
        options: { emailRedirectTo }
      });
      if(error) throw error;
      if(data.session) {
        await supabase.auth.signOut();
      }
      setMessage("Registration submitted. Check your inbox for the verification email. Workspace access remains restricted until an administrator approves your account.");
    } catch(err) { setError(err instanceof Error ? err.message : "Unable to create your account."); }
    finally { setBusy(false); }
  }

  return <main className="auth-shell"><div className="auth-card"><div className="auth-brand"><span><Shield size={21}/></span><b>BUG HUNTER <i>PRO</i></b></div><div className="auth-eyebrow"><UserPlus size={13}/> REQUEST WORKSPACE ACCESS</div><h1>Create your account.</h1><p className="auth-subtitle">Register with your email. Verification and administrator approval are required before workspace access.</p><form onSubmit={signUp}><label htmlFor="email">Email address</label><input id="email" type="email" autoComplete="email" required value={email} onChange={e=>setEmail(e.target.value)} placeholder="you@company.com"/><label htmlFor="password">Password</label><input id="password" type="password" autoComplete="new-password" minLength={8} required value={password} onChange={e=>setPassword(e.target.value)} placeholder="At least 8 characters"/><label htmlFor="confirm-password">Confirm password</label><input id="confirm-password" type="password" autoComplete="new-password" minLength={8} required value={confirmPassword} onChange={e=>setConfirmPassword(e.target.value)} placeholder="Re-enter your password"/><button className="auth-submit" disabled={busy}>{busy?"Creating account...":"Create account"} <ArrowRight size={16}/></button></form>{error&&<div className="auth-error">{error}</div>}{message&&<div className="auth-message">{message}</div>}<div className="auth-foot"><Shield size={12}/> Account creation does not grant scan permissions.</div><Link href="/login" className="auth-back">Already registered? Sign in</Link></div></main>;
}
