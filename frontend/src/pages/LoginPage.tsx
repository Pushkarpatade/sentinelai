import React, { useState, useEffect } from 'react';
import axios from 'axios';
import {
  Shield,
  Lock,
  Mail,
  MapPin,
  CheckCircle2,
  AlertCircle,
  KeyRound,
  Eye,
  EyeOff,
  ArrowRight,
  ArrowLeft,
  ShieldAlert,
  Fingerprint,
  Zap,
  Clock,
  Sparkles,
  Info,
  ChevronDown,
  ChevronUp,
} from 'lucide-react';
import type { AuthUser } from '../types';

import { API_BASE } from '../config';

interface LoginPageProps {
  onLoginSuccess: (token: string, user: AuthUser) => void;
}

interface DirectoryUser {
  id: number;
  username: string;
  full_name: string;
  email: string;
  role: string;
  role_display: string;
  department: string;
  allowed_zone: string;
  allowed_city: string;
  geo_radius_km: number;
  permissions: string[];
  cipher_preview: string;
}

interface LocationPreset {
  id: string;
  zone: string;
  city: string;
  shortLabel: string;
  lat: number;
  lon: number;
  badge: string;
  isAuthorizedCampus: boolean;
}

const LOCATION_PRESETS: LocationPreset[] = [
  {
    id: 'campus',
    zone: 'MIT_ADT_CAMPUS_SOC',
    city: 'MIT ADT University Campus, Pune (Authorized SOC)',
    shortLabel: 'MIT ADT Campus (Authorized)',
    lat: 18.4901,
    lon: 74.0255,
    badge: 'Authorized Zone',
    isAuthorizedCampus: true,
  },
  {
    id: 'hometown',
    zone: 'HOMETOWN_REMOTE',
    city: 'Nashik — Hometown Home Wi-Fi (169 km outside)',
    shortLabel: 'Hometown Wi-Fi (169 km)',
    lat: 19.9975,
    lon: 73.7898,
    badge: 'Untrusted (403 Block)',
    isAuthorizedCampus: false,
  },
  {
    id: 'mumbai',
    zone: 'EXTERNAL_PUBLIC_WIFI',
    city: 'Mumbai — Public Remote Network (149 km outside)',
    shortLabel: 'Mumbai Remote (149 km)',
    lat: 19.076,
    lon: 72.8777,
    badge: 'Untrusted (403 Block)',
    isAuthorizedCampus: false,
  },
];

const DEFAULT_PASSWORDS: Record<string, string> = {
  'pushkarpatade97@gmail.com': 'Pushkar@SOC2026',
  'pushkar': 'Pushkar@SOC2026',
  'myselfaaglave27@gmail.com': 'Sanchit@SOC2026',
  'sanchit': 'Sanchit@SOC2026',
  'sarangbele121@gmail.com': 'Sarang@SOC2026',
  'sarang': 'Sarang@SOC2026',
};

export const LoginPage: React.FC<LoginPageProps> = ({ onLoginSuccess }) => {
  const [step, setStep] = useState<'credentials' | 'mfa'>('credentials');
  const [identifier, setIdentifier] = useState('pushkarpatade97@gmail.com');
  const [password, setPassword] = useState('Pushkar@SOC2026');
  const [showPassword, setShowPassword] = useState(false);
  const [selectedLoc, setSelectedLoc] = useState<LocationPreset>(LOCATION_PRESETS[0]);
  const [showRbacDetails, setShowRbacDetails] = useState(false);

  // MFA Step 2 state
  const [challengeId, setChallengeId] = useState('');
  const [maskedEmail, setMaskedEmail] = useState('');
  const [pendingUserName, setPendingUserName] = useState('');
  const [pendingRoleDisplay, setPendingRoleDisplay] = useState('');
  const [locationVerifiedMsg, setLocationVerifiedMsg] = useState('');
  const [deliveryMessage, setDeliveryMessage] = useState('');
  const [deliveryProvider, setDeliveryProvider] = useState('');
  const [devOtp, setDevOtp] = useState<string | null>(null);
  const [otpDigits, setOtpDigits] = useState<string[]>(['', '', '', '', '', '']);
  const [secondsLeft, setSecondsLeft] = useState(300);

  // UI feedback
  const [isLoading, setIsLoading] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [geofenceAlert, setGeofenceAlert] = useState<{
    message: string;
    allowed_city: string;
    attempted_city: string;
    distance_km: number | null;
    user: string;
  } | null>(null);

  const [directoryUsers, setDirectoryUsers] = useState<DirectoryUser[]>([]);

  useEffect(() => {
    axios
      .get(`${API_BASE}/auth/users`)
      .then((res) => {
        setDirectoryUsers(res.data);
      })
      .catch(() => {});
  }, []);

  useEffect(() => {
    if (step !== 'mfa' || secondsLeft <= 0) return;
    const timer = setInterval(() => setSecondsLeft((s) => Math.max(0, s - 1)), 1000);
    return () => clearInterval(timer);
  }, [step, secondsLeft]);

  // Find currently active user in directory
  const activeUser = directoryUsers.find(
    (u) =>
      u.email.toLowerCase() === identifier.toLowerCase() ||
      u.username.toLowerCase() === identifier.toLowerCase()
  ) || directoryUsers[0];

  const handleStep1Submit = async (e: React.FormEvent) => {
    e.preventDefault();
    setErrorMsg(null);
    setGeofenceAlert(null);
    setIsLoading(true);

    try {
      const res = await axios.post(
        `${API_BASE}/auth/login`,
        {
          identifier,
          password,
          location_zone: selectedLoc.zone,
          location_city: selectedLoc.city,
          lat: selectedLoc.lat,
          lon: selectedLoc.lon,
          token_saver_mode: false,
        },
        { timeout: 30000 }
      );

      const d = res.data;
      setChallengeId(d.challenge_id);
      setMaskedEmail(d.masked_email);
      setPendingUserName(d.full_name);
      setPendingRoleDisplay(d.role_display);
      setLocationVerifiedMsg(d.location_verified_msg);
      setDeliveryMessage(d.delivery_message);
      setDeliveryProvider(d.delivery_provider);
      setDevOtp(d.dev_otp || null);
      setSecondsLeft(d.expires_in_seconds || 300);
      setOtpDigits(['', '', '', '', '', '']);
      setStep('mfa');
    } catch (err: any) {
      const detail = err?.response?.data?.detail;
      if (detail && typeof detail === 'object' && detail.code === 'GEOFENCE_BLOCKED') {
        setGeofenceAlert({
          message: detail.message,
          allowed_city: detail.allowed_city,
          attempted_city: detail.attempted_city,
          distance_km: detail.distance_km,
          user: detail.user,
        });
      } else {
        setErrorMsg(typeof detail === 'string' ? detail : 'Login failed. Please check your credentials.');
      }
    } finally {
      setIsLoading(false);
    }
  };

  const handleOtpChange = (index: number, val: string) => {
    const cleaned = val.replace(/\D/g, '');
    if (cleaned.length > 1) {
      // Pasting full 6-digit code
      const pasted = cleaned.slice(0, 6).split('');
      const updated = [...otpDigits];
      pasted.forEach((ch, i) => {
        if (i < 6) updated[i] = ch;
      });
      setOtpDigits(updated);
      const nextInput = document.getElementById(`otp-input-${Math.min(5, pasted.length)}`);
      nextInput?.focus();
      return;
    }

    const updated = [...otpDigits];
    updated[index] = cleaned;
    setOtpDigits(updated);

    if (cleaned && index < 5) {
      const next = document.getElementById(`otp-input-${index + 1}`);
      next?.focus();
    }
  };

  const handleOtpKeyDown = (index: number, e: React.KeyboardEvent<HTMLInputElement>) => {
    if (e.key === 'Backspace' && !otpDigits[index] && index > 0) {
      const prev = document.getElementById(`otp-input-${index - 1}`);
      prev?.focus();
    }
  };

  const handleStep2Verify = async (e: React.FormEvent) => {
    e.preventDefault();
    setErrorMsg(null);
    setIsLoading(true);
    const code = otpDigits.join('');

    try {
      const res = await axios.post(
        `${API_BASE}/auth/verify-mfa`,
        {
          challenge_id: challengeId,
          otp_code: code.trim(),
        },
        { timeout: 30000 }
      );
      onLoginSuccess(res.data.access_token, res.data.user);
    } catch (err: any) {
      const detail = err?.response?.data?.detail;
      setErrorMsg(typeof detail === 'string' ? detail : 'Invalid or expired OTP security code.');
    } finally {
      setIsLoading(false);
    }
  };

  const handleQuickBypass = async () => {
    setErrorMsg(null);
    setGeofenceAlert(null);
    setIsLoading(true);
    try {
      const res = await axios.post(
        `${API_BASE}/auth/quick-bypass`,
        {
          identifier,
          location_zone: selectedLoc.zone,
          location_city: selectedLoc.city,
          lat: selectedLoc.lat,
          lon: selectedLoc.lon,
        },
        { timeout: 30000 }
      );
      onLoginSuccess(res.data.access_token, res.data.user);
    } catch (err: any) {
      const detail = err?.response?.data?.detail;
      if (detail && typeof detail === 'object' && detail.code === 'GEOFENCE_BLOCKED') {
        setGeofenceAlert({
          message: detail.message,
          allowed_city: detail.allowed_city,
          attempted_city: detail.attempted_city,
          distance_km: detail.distance_km,
          user: detail.user,
        });
      } else {
        setErrorMsg(typeof detail === 'string' ? detail : 'Inspection bypass failed.');
      }
    } finally {
      setIsLoading(false);
    }
  };

  const handleDetectRealGPS = () => {
    if (!navigator.geolocation) {
      setErrorMsg('Browser Geolocation API is unavailable in this environment.');
      return;
    }
    navigator.geolocation.getCurrentPosition(
      (pos) => {
        const lat = Number(pos.coords.latitude.toFixed(4));
        const lon = Number(pos.coords.longitude.toFixed(4));
        setSelectedLoc({
          id: 'live_gps',
          zone: 'MIT_ADT_CAMPUS_SOC',
          city: `Live GPS (${lat}°N, ${lon}°E)`,
          shortLabel: `Live GPS (${lat}°, ${lon}°)`,
          lat,
          lon,
          badge: 'Live GPS',
          isAuthorizedCampus: true,
        });
      },
      () => {
        setErrorMsg('Location permission was denied. Select an authorized preset below.');
      }
    );
  };

  const formatTimer = (sec: number) => {
    const m = Math.floor(sec / 60);
    const s = sec % 60;
    return `${m}:${String(s).padStart(2, '0')}`;
  };

  const selectUser = (u: DirectoryUser) => {
    setIdentifier(u.email);
    setPassword(DEFAULT_PASSWORDS[u.email.toLowerCase()] || DEFAULT_PASSWORDS[u.username.toLowerCase()] || '');
    setStep('credentials');
    setGeofenceAlert(null);
    setErrorMsg(null);
  };

  return (
    <div className="min-h-screen w-screen bg-gradient-to-br from-slate-50 via-white to-blue-50/40 text-slate-800 flex flex-col items-center justify-center p-4 sm:p-6 relative antialiased selection:bg-indigo-100 selection:text-indigo-900">
      {/* Subtle modern background grid */}
      <div
        className="absolute inset-0 pointer-events-none opacity-[0.035]"
        style={{
          backgroundImage: `radial-gradient(#0f172a 1px, transparent 1px)`,
          backgroundSize: '24px 24px',
        }}
      />

      {/* Ambient Top Glow */}
      <div className="absolute top-0 inset-x-0 h-96 bg-gradient-to-b from-indigo-100/40 via-blue-50/20 to-transparent pointer-events-none" />

      {/* Main Container */}
      <div className="relative z-10 w-full max-w-xl">
        {/* Top Brand Header */}
        <div className="text-center mb-6">
          <div className="inline-flex items-center justify-center w-12 h-12 rounded-2xl bg-gradient-to-tr from-indigo-600 to-blue-500 text-white shadow-xl shadow-indigo-500/25 mb-3">
            <Shield className="w-6 h-6 stroke-[2.2]" />
          </div>
          <h1 className="text-2xl font-bold tracking-tight text-slate-900 flex items-center justify-center gap-2">
            SentinelAI
            <span className="text-xs font-semibold px-2 py-0.5 rounded-full bg-indigo-50 text-indigo-700 border border-indigo-200">
              2.0 Zero-Trust
            </span>
          </h1>
          <p className="text-xs text-slate-500 mt-1 max-w-sm mx-auto font-medium">
            Enterprise RBAC • AES-256-GCM Vault • MFA Security Gateway
          </p>
        </div>

        {/* Crisp White Authentication Card */}
        <div className="bg-white/95 backdrop-blur-xl border border-slate-200/90 rounded-3xl shadow-xl shadow-slate-200/60 p-6 sm:p-8 transition-all">
          
          {/* Quick Account Switcher (Interactive Pills) */}
          <div className="mb-6">
            <div className="flex items-center justify-between mb-2">
              <span className="text-[11px] font-semibold text-slate-500 uppercase tracking-wider flex items-center gap-1.5">
                <Fingerprint className="w-3.5 h-3.5 text-indigo-600" />
                Select SOC Identity
              </span>
              <span className="text-[11px] text-slate-400 font-medium">
                1-Click Switch
              </span>
            </div>

            <div className="grid grid-cols-3 gap-2">
              {directoryUsers.map((u) => {
                const isSelected =
                  identifier.toLowerCase() === u.email.toLowerCase() ||
                  identifier.toLowerCase() === u.username.toLowerCase();
                const firstName = u.full_name.split(' ')[0];

                return (
                  <button
                    key={u.id}
                    type="button"
                    onClick={() => selectUser(u)}
                    className={`p-2.5 rounded-2xl border text-left transition-all cursor-pointer flex flex-col justify-between ${
                      isSelected
                        ? 'bg-indigo-50/70 border-indigo-400 ring-2 ring-indigo-500/20 shadow-sm'
                        : 'bg-slate-50/60 border-slate-200 hover:border-slate-300 hover:bg-slate-50'
                    }`}
                  >
                    <div className="flex items-center gap-2 mb-1">
                      <div
                        className={`w-6 h-6 rounded-full flex items-center justify-center text-[10px] font-bold ${
                          u.role === 'SOC_ADMIN'
                            ? 'bg-purple-600 text-white'
                            : u.role === 'SENIOR_ANALYST'
                            ? 'bg-blue-600 text-white'
                            : 'bg-emerald-600 text-white'
                        }`}
                      >
                        {firstName[0]}
                      </div>
                      <span className="text-xs font-bold text-slate-800 truncate">
                        {firstName}
                      </span>
                    </div>
                    <span
                      className={`text-[9px] font-semibold px-1.5 py-0.5 rounded-md inline-block truncate ${
                        u.role === 'SOC_ADMIN'
                          ? 'bg-purple-100/80 text-purple-700'
                          : u.role === 'SENIOR_ANALYST'
                          ? 'bg-blue-100/80 text-blue-700'
                          : 'bg-emerald-100/80 text-emerald-700'
                      }`}
                    >
                      {u.role === 'SOC_ADMIN' ? 'Full Admin' : u.role === 'SENIOR_ANALYST' ? 'Sr Analyst' : 'Jr Viewer'}
                    </span>
                  </button>
                );
              })}
            </div>
          </div>

          {/* STEP 1: IDENTITY & GEOFENCE FORM */}
          {step === 'credentials' && (
            <form onSubmit={handleStep1Submit} className="space-y-4">
              {/* Geofence Alert (HTTP 403) */}
              {geofenceAlert && (
                <div className="p-3.5 rounded-2xl bg-rose-50 border border-rose-200 text-rose-900 space-y-1">
                  <div className="flex items-center gap-1.5 text-xs font-bold text-rose-700">
                    <ShieldAlert className="w-4 h-4 shrink-0" />
                    Zero-Trust Access Blocked (HTTP 403)
                  </div>
                  <p className="text-xs text-rose-700 leading-relaxed font-normal">
                    {geofenceAlert.message}
                  </p>
                  <div className="pt-1 flex flex-wrap gap-2 text-[10px] font-semibold text-rose-600">
                    <span className="px-2 py-0.5 bg-rose-100 rounded-md">
                      Allowed: {geofenceAlert.allowed_city}
                    </span>
                    {geofenceAlert.distance_km && (
                      <span className="px-2 py-0.5 bg-rose-100 rounded-md">
                        {geofenceAlert.distance_km} km outside boundary
                      </span>
                    )}
                  </div>
                </div>
              )}

              {/* General Error Banner */}
              {errorMsg && (
                <div className="p-3 rounded-xl bg-amber-50 border border-amber-200 text-amber-800 text-xs flex items-center gap-2">
                  <AlertCircle className="w-4 h-4 shrink-0 text-amber-600" />
                  <span className="font-medium">{errorMsg}</span>
                </div>
              )}

              {/* Inputs */}
              <div className="space-y-3">
                {/* Email Field */}
                <div>
                  <label className="block text-xs font-semibold text-slate-700 mb-1">
                    SOC Email
                  </label>
                  <div className="relative">
                    <Mail className="w-4 h-4 text-slate-400 absolute left-3.5 top-1/2 -translate-y-1/2" />
                    <input
                      type="text"
                      required
                      value={identifier}
                      onChange={(e) => setIdentifier(e.target.value)}
                      placeholder="soc-operator@mitadt.edu.in"
                      className="w-full bg-slate-50/70 border border-slate-200 rounded-xl pl-10 pr-3.5 py-2.5 text-xs text-slate-900 font-medium placeholder-slate-400 focus:bg-white focus:outline-none focus:border-indigo-500 focus:ring-4 focus:ring-indigo-500/10 transition-all"
                    />
                  </div>
                </div>

                {/* Password Field */}
                <div>
                  <div className="flex items-center justify-between mb-1">
                    <label className="block text-xs font-semibold text-slate-700">
                      Vault Password
                    </label>
                    <span className="text-[10px] font-semibold text-indigo-600 bg-indigo-50 px-2 py-0.5 rounded-full">
                      AES-256-GCM
                    </span>
                  </div>
                  <div className="relative">
                    <Lock className="w-4 h-4 text-slate-400 absolute left-3.5 top-1/2 -translate-y-1/2" />
                    <input
                      type={showPassword ? 'text' : 'password'}
                      required
                      value={password}
                      onChange={(e) => setPassword(e.target.value)}
                      placeholder="Enter cryptographic vault password"
                      className="w-full bg-slate-50/70 border border-slate-200 rounded-xl pl-10 pr-10 py-2.5 text-xs text-slate-900 font-medium placeholder-slate-400 focus:bg-white focus:outline-none focus:border-indigo-500 focus:ring-4 focus:ring-indigo-500/10 transition-all"
                    />
                    <button
                      type="button"
                      onClick={() => setShowPassword((v) => !v)}
                      className="absolute right-3 top-1/2 -translate-y-1/2 text-slate-400 hover:text-slate-600 cursor-pointer"
                    >
                      {showPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                    </button>
                  </div>
                </div>

                {/* Compressed Location Context (Clean Segmented Selector) */}
                <div className="pt-1">
                  <div className="flex items-center justify-between mb-1.5">
                    <label className="text-xs font-semibold text-slate-700 flex items-center gap-1.5">
                      <MapPin className="w-3.5 h-3.5 text-indigo-600" />
                      Zero-Trust Geofence Context
                    </label>
                    <button
                      type="button"
                      onClick={handleDetectRealGPS}
                      className="text-[11px] font-semibold text-indigo-600 hover:text-indigo-800 transition-colors cursor-pointer"
                    >
                      Use Live GPS
                    </button>
                  </div>

                  <div className="grid grid-cols-3 gap-1.5 p-1 bg-slate-100 rounded-2xl border border-slate-200">
                    {LOCATION_PRESETS.map((loc) => {
                      const isActive = selectedLoc.id === loc.id;
                      return (
                        <button
                          key={loc.id}
                          type="button"
                          onClick={() => {
                            setSelectedLoc(loc);
                            setGeofenceAlert(null);
                          }}
                          className={`py-2 px-2 rounded-xl text-center transition-all cursor-pointer flex flex-col items-center justify-center gap-1 ${
                            isActive
                              ? loc.isAuthorizedCampus
                                ? 'bg-white text-emerald-800 shadow-sm border border-emerald-200 font-bold'
                                : 'bg-white text-rose-800 shadow-sm border border-rose-200 font-bold'
                              : 'text-slate-600 hover:text-slate-900 font-medium'
                          }`}
                        >
                          <div className="flex items-center gap-1">
                            <span
                              className={`w-1.5 h-1.5 rounded-full ${
                                loc.isAuthorizedCampus ? 'bg-emerald-500' : 'bg-rose-500'
                              }`}
                            />
                            <span className="text-[11px] truncate">
                              {loc.id === 'campus' ? 'Campus SOC' : loc.id === 'hometown' ? 'Hometown' : 'Mumbai'}
                            </span>
                          </div>
                          <span className="text-[9px] text-slate-400 font-normal">
                            {loc.isAuthorizedCampus ? 'Authorized' : 'Untrusted'}
                          </span>
                        </button>
                      );
                    })}
                  </div>
                </div>
              </div>

              {/* Active Role Quick Banner */}
              <div className="p-3 rounded-2xl bg-slate-50 border border-slate-200 flex items-center justify-between text-xs">
                <div className="flex items-center gap-2">
                  <div className="w-2 h-2 rounded-full bg-emerald-500" />
                  <span className="font-semibold text-slate-700">
                    {activeUser?.full_name || 'Pushkar Patade'}
                  </span>
                  <span className="text-slate-400">•</span>
                  <span className="text-slate-500 font-mono text-[11px]">
                    {activeUser?.role || 'SOC_ADMIN'}
                  </span>
                </div>
                <span className="text-[10px] font-semibold text-indigo-700 bg-indigo-50 border border-indigo-200 px-2 py-0.5 rounded-md">
                  {activeUser?.allowed_zone === 'GLOBAL_OVERRIDE'
                    ? 'Global Admin Override'
                    : '15 km Campus Geofence'}
                </span>
              </div>

              {/* Primary Investor MFA Action */}
              <button
                type="submit"
                disabled={isLoading}
                className="w-full py-3 rounded-xl bg-indigo-600 hover:bg-indigo-700 active:bg-indigo-800 text-white font-semibold text-xs uppercase tracking-wider shadow-lg shadow-indigo-600/20 transition-all flex items-center justify-center gap-2 disabled:opacity-50 cursor-pointer"
              >
                <Mail className="w-4 h-4" />
                <span>
                  {isLoading ? 'Verifying Zero-Trust Context...' : 'Send Live Email OTP (Resend Mode)'}
                </span>
                <ArrowRight className="w-4 h-4 ml-0.5" />
              </button>

              {/* Compressed Sideway Path (0 Token Bypass) */}
              <div className="pt-1">
                <div className="relative flex py-1.5 items-center">
                  <div className="flex-grow border-t border-slate-200" />
                  <span className="flex-shrink mx-3 text-[10px] font-semibold text-slate-400 uppercase tracking-wider">
                    Or Developer Sideway Path
                  </span>
                  <div className="flex-grow border-t border-slate-200" />
                </div>

                <button
                  type="button"
                  disabled={isLoading}
                  onClick={handleQuickBypass}
                  className="w-full py-2.5 rounded-xl bg-slate-50 hover:bg-slate-100 border border-slate-200 text-slate-700 font-semibold text-xs transition-all flex items-center justify-center gap-2 cursor-pointer shadow-sm hover:border-slate-300"
                >
                  <Zap className="w-3.5 h-3.5 text-amber-500 fill-amber-500" />
                  <span>Quick SOC Inspection Bypass (0 Email Tokens Used)</span>
                </button>
                <p className="text-[10px] text-center text-slate-400 mt-1.5">
                  Instant internal access — strictly verifies Geofence and RBAC permissions.
                </p>
              </div>
            </form>
          )}

          {/* STEP 2: MFA OTP VERIFICATION VIEW */}
          {step === 'mfa' && (
            <form onSubmit={handleStep2Verify} className="space-y-4">
              <div className="flex items-center justify-between pb-3 border-b border-slate-100">
                <div>
                  <h2 className="text-sm font-bold text-slate-900 flex items-center gap-1.5">
                    <KeyRound className="w-4 h-4 text-emerald-600" />
                    Enter Security Code
                  </h2>
                  <p className="text-xs text-slate-500 mt-0.5">
                    Authenticating <strong className="text-slate-800">{pendingUserName}</strong> ({pendingRoleDisplay})
                  </p>
                </div>
                <div className="flex items-center gap-1.5 px-2.5 py-1 rounded-full bg-amber-50 border border-amber-200 text-amber-700 font-mono text-xs font-semibold">
                  <Clock className="w-3.5 h-3.5" />
                  {formatTimer(secondsLeft)}
                </div>
              </div>

              {/* Status Note */}
              <div className="p-3 rounded-xl bg-emerald-50 border border-emerald-200 text-emerald-900 text-xs flex items-center gap-2">
                <CheckCircle2 className="w-4 h-4 text-emerald-600 shrink-0" />
                <div className="leading-snug">
                  <span className="font-semibold block">Geofence &amp; AES-256 Password Cleared</span>
                  <span className="text-[11px] text-emerald-700">{locationVerifiedMsg}</span>
                </div>
              </div>

              {/* Delivery notification */}
              <div className="space-y-1.5">
                <div className="text-[11px] text-slate-500 bg-slate-50 p-2.5 rounded-xl border border-slate-200 font-medium flex items-center justify-between">
                  <span>Code dispatched via <strong>{deliveryProvider || 'Resend API'}</strong> to:</span>
                  <span className="font-mono text-slate-700 font-bold">{maskedEmail}</span>
                </div>
                {deliveryMessage && (
                  <p className="text-[10px] text-slate-400 font-mono px-1">
                    {deliveryMessage}
                  </p>
                )}
              </div>

              {/* Dev / Quick Fill OTP Pill (if active) */}
              {devOtp && (
                <div className="p-2.5 rounded-xl bg-indigo-50 border border-indigo-200 flex items-center justify-between text-xs">
                  <div className="flex items-center gap-2">
                    <Sparkles className="w-3.5 h-3.5 text-indigo-600" />
                    <span className="text-slate-600 text-[11px]">Dev OTP:</span>
                    <span className="font-mono font-bold tracking-widest text-indigo-900 text-sm">
                      {devOtp}
                    </span>
                  </div>
                  <button
                    type="button"
                    onClick={() => {
                      const digits = devOtp.slice(0, 6).split('');
                      setOtpDigits(digits);
                    }}
                    className="px-2.5 py-1 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white text-[10px] font-semibold cursor-pointer"
                  >
                    Auto-Fill
                  </button>
                </div>
              )}

              {/* Error Message */}
              {errorMsg && (
                <div className="p-3 rounded-xl bg-rose-50 border border-rose-200 text-rose-800 text-xs flex items-center gap-2">
                  <AlertCircle className="w-4 h-4 shrink-0 text-rose-600" />
                  <span className="font-medium">{errorMsg}</span>
                </div>
              )}

              {/* Modern 6-Box OTP Input */}
              <div>
                <label className="block text-center text-xs font-semibold text-slate-700 mb-2">
                  6-Digit Verification Code
                </label>
                <div className="flex justify-center gap-2 sm:gap-3">
                  {otpDigits.map((digit, idx) => (
                    <input
                      key={idx}
                      id={`otp-input-${idx}`}
                      type="text"
                      inputMode="numeric"
                      maxLength={1}
                      value={digit}
                      onChange={(e) => handleOtpChange(idx, e.target.value)}
                      onKeyDown={(e) => handleOtpKeyDown(idx, e)}
                      className="w-11 h-13 sm:w-12 sm:h-14 text-center text-xl font-bold font-mono text-slate-900 bg-slate-50 border-2 border-slate-200 rounded-xl focus:bg-white focus:border-indigo-500 focus:ring-4 focus:ring-indigo-500/10 focus:outline-none transition-all"
                    />
                  ))}
                </div>
              </div>

              {/* Actions */}
              <div className="flex gap-2 pt-2">
                <button
                  type="button"
                  onClick={() => {
                    setStep('credentials');
                    setErrorMsg(null);
                  }}
                  className="px-4 py-2.5 rounded-xl bg-slate-100 hover:bg-slate-200 text-slate-700 font-semibold text-xs flex items-center gap-1.5 cursor-pointer"
                >
                  <ArrowLeft className="w-3.5 h-3.5" />
                  <span>Back</span>
                </button>
                <button
                  type="submit"
                  disabled={isLoading || otpDigits.join('').length !== 6}
                  className="flex-1 py-2.5 rounded-xl bg-indigo-600 hover:bg-indigo-700 text-white font-semibold text-xs uppercase tracking-wider shadow-lg shadow-indigo-600/20 transition-all disabled:opacity-40 cursor-pointer flex items-center justify-center gap-2"
                >
                  <span>{isLoading ? 'Verifying Token...' : 'Verify & Enter SOC'}</span>
                  <ArrowRight className="w-3.5 h-3.5" />
                </button>
              </div>
            </form>
          )}

          {/* Expandable Zero-Trust Architecture Info */}
          <div className="mt-5 pt-4 border-t border-slate-100">
            <button
              type="button"
              onClick={() => setShowRbacDetails((v) => !v)}
              className="w-full flex items-center justify-between text-[11px] font-semibold text-slate-500 hover:text-slate-800 transition-colors cursor-pointer"
            >
              <span className="flex items-center gap-1.5">
                <Info className="w-3.5 h-3.5 text-indigo-600" />
                Zero-Trust Policy Matrix &amp; Cryptographic Proofs
              </span>
              {showRbacDetails ? <ChevronUp className="w-3.5 h-3.5" /> : <ChevronDown className="w-3.5 h-3.5" />}
            </button>

            {showRbacDetails && (
              <div className="mt-3 p-3.5 rounded-2xl bg-slate-50 border border-slate-200/90 text-[11px] space-y-2 text-slate-600 animate-fadeIn">
                <div className="grid grid-cols-2 gap-2 pb-2 border-b border-slate-200">
                  <div>
                    <span className="text-[10px] text-slate-400 block uppercase font-bold">Password Cipher</span>
                    <span className="font-mono text-slate-800 font-semibold">AES-256-GCM + PBKDF2</span>
                  </div>
                  <div>
                    <span className="text-[10px] text-slate-400 block uppercase font-bold">Session Security</span>
                    <span className="font-mono text-slate-800 font-semibold">Signed HS256 JWT</span>
                  </div>
                </div>

                <div className="space-y-1.5 pt-1">
                  <div className="flex items-center justify-between">
                    <span className="font-medium text-slate-700">Pushkar Patade (SOC Admin):</span>
                    <span className="text-purple-700 font-semibold">11/11 Perms • Laptop Override</span>
                  </div>
                  <div className="flex items-center justify-between">
                    <span className="font-medium text-slate-700">Sanchit Agalave (Sr Analyst):</span>
                    <span className="text-blue-700 font-semibold">8/11 Perms • 15 km Campus Only</span>
                  </div>
                  <div className="flex items-center justify-between">
                    <span className="font-medium text-slate-700">Sarang Bele (Jr Viewer):</span>
                    <span className="text-emerald-700 font-semibold">5/11 Perms • Read-Only Viewer</span>
                  </div>
                </div>
              </div>
            )}
          </div>
        </div>

        {/* Footer note */}
        <div className="text-center mt-5 text-[11px] text-slate-400 flex items-center justify-center gap-4">
          <span>Protected by NIST SP 800-207 Zero-Trust Architecture</span>
          <span>•</span>
          <span>Resend MFA Enabled</span>
        </div>
      </div>
    </div>
  );
};
