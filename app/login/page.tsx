"use client";

import { useState } from "react";
import { useRouter } from "next/navigation";
import { createClient } from "@/lib/supabase/client";
import { Shield, LockKeyhole, ArrowRight } from "lucide-react";
import Link from "next/link";

export default function LoginPage() {
  const router = useRouter();
  const [email,setEmail]=useState("");
  const [password,setPassword]=useState("");
  const [busy,setBusy]=useState(false);
  const [message,setMessage]=useState("");
  const [error,setError]=useState("");

  async function signIn(e:React.FormEvent) {
    e.preventDefault(); setBusy(true); setError(""); setMessage("");
    try {
      const supabase=createClient();
      const {error}=await supabase.auth.signInWithPassword({email,password});
      if(error) throw error;
      router.replace("/"); router.refresh();
    } catch(err) { setError(err instanceof Error ? err.message : "Unable to sign in."); }
    finally { setBusy(false); }
  }

  async function forgotPassword() {
    if(!email.trim()) {setError("Enter your account email first.");return;}
    setBusy(true);setError("");setMessage("");
    try {
      const supabase=createClient();
      const redirectTo = process.env.NEXT_PUBLIC_SITE_URL ? process.env.NEXT_PUBLIC_SITE_URL + "/auth/reset-password" : window.location.origin + "/auth/reset-password";
      const {error}=await supabase.auth.resetPasswordForEmail(email,{redirectTo});
      if(error) throw error;
      setMessage("If an account exists for this address, a password reset email has been sent.");
    } catch(err) {setError(err instanceof Error ? err.message : "Unable to request password reset.");}
    finally {setBusy(false);}
  }

  return <main className="auth-shell"><div className="auth-card"><div className="auth-brand"><span><Shield size={21}/></span><b>BUG HUNTER <i>PRO</i></b></div><div className="auth-eyebrow"><LockKeyhole size={13}/> RESTRICTED WORKSPACE</div><h1>Welcome back.</h1><p className="auth-subtitle">Sign in with an account invited by your workspace administrator.</p><form onSubmit={signIn}><label htmlFor="email">Email address</label><input id="email" type="email" autoComplete="email" required value={email} onChange={e=>setEmail(e.target.value)} placeholder="you@company.com"/><label htmlFor="password">Password</label><input id="password" type="password" autoComplete="current-password" required value={password} onChange={e=>setPassword(e.target.value)} placeholder="Enter your password"/><button className="auth-submit" disabled={busy}>{busy?"Signing in...":"Sign in"} <ArrowRight size={16}/></button></form><button className="forgot-link" onClick={forgotPassword} disabled={busy}>Forgot password?</button>{error&&<div className="auth-error">{error}</div>}{message&&<div className="auth-message">{message}</div>}<div className="auth-foot"><LockKeyhole size={12}/> Sign in only after email verification and workspace approval.</div><Link href="/signup" className="auth-back">New here? Create an account</Link></div></main>;
}
