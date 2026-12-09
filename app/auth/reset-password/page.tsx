"use client";
import { useState } from "react";
import { useRouter } from "next/navigation";
import { createClient } from "@/lib/supabase/client";
import { Shield, LockKeyhole } from "lucide-react";

export default function ResetPasswordPage(){
 const router=useRouter();const [password,setPassword]=useState("");const [confirm,setConfirm]=useState("");const [busy,setBusy]=useState(false);const [error,setError]=useState("");const [success,setSuccess]=useState("");
 async function update(e:React.FormEvent){e.preventDefault();setError("");setSuccess("");if(password.length<10){setError("Use at least 10 characters.");return;}if(password!==confirm){setError("Passwords do not match.");return;}setBusy(true);try{const supabase=createClient();const {error}=await supabase.auth.updateUser({password});if(error)throw error;setSuccess("Password updated. You can now return to the workspace.");setTimeout(()=>router.replace("/"),1200);}catch(err){setError(err instanceof Error?err.message:"Password update failed.");}finally{setBusy(false);}}
 return <main className="auth-shell"><div className="auth-card"><div className="auth-brand"><span><Shield size={21}/></span><b>BUG HUNTER <i>PRO</i></b></div><div className="auth-eyebrow"><LockKeyhole size={13}/> ACCOUNT SECURITY</div><h1>Set a new password.</h1><p className="auth-subtitle">Choose a strong password for your account.</p><form onSubmit={update}><label htmlFor="new-password">New password</label><input id="new-password" type="password" minLength={10} autoComplete="new-password" required value={password} onChange={e=>setPassword(e.target.value)} placeholder="At least 10 characters"/><label htmlFor="confirm-password">Confirm password</label><input id="confirm-password" type="password" required value={confirm} onChange={e=>setConfirm(e.target.value)} placeholder="Re-enter password"/><button className="auth-submit" disabled={busy}>{busy?"Updating...":"Update password"}</button></form>{error&&<div className="auth-error">{error}</div>}{success&&<div className="auth-message">{success}</div>}</div></main>;
}
