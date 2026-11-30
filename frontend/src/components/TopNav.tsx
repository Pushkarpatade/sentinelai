import React from 'react';
import { Search, Bell, Clock, Radio, BrainCircuit, LogOut, MapPin, Menu, X } from 'lucide-react';
import type { AuthUser } from '../types';

interface TopNavProps {
  onSearch?: (term: string) => void;
  onToggleChat: () => void;
  isChatOpen: boolean;
  currentUser?: AuthUser | null;
  onLogout?: () => void;
  onToggleMobileMenu?: () => void;
  isMobileMenuOpen?: boolean;
}

export const TopNav: React.FC<TopNavProps> = ({
  onToggleChat,
  isChatOpen,
  currentUser,
  onLogout,
  onToggleMobileMenu,
  isMobileMenuOpen = false,
}) => {
  const roleBadgeColor =
    currentUser?.role === 'SOC_ADMIN'
      ? 'bg-purple-500/20 text-purple-300 border-purple-500/40'
      : currentUser?.role === 'SENIOR_ANALYST'
      ? 'bg-blue-500/20 text-blue-300 border-blue-500/40'
      : 'bg-amber-500/20 text-amber-300 border-amber-500/40';

  return (
    <header className="h-14 bg-white border-b border-slate-200 px-3 md:px-6 flex items-center justify-between shrink-0 select-none z-30">
      {/* Mobile Hamburger & Search Bar */}
      <div className="flex items-center gap-1.5 md:gap-2 flex-1 max-w-[200px] sm:max-w-xs md:max-w-sm lg:max-w-md">
        <button
          onClick={onToggleMobileMenu}
          className="p-1.5 text-slate-700 hover:text-blue-600 md:hidden rounded-lg hover:bg-slate-100 transition-colors cursor-pointer shrink-0"
          aria-label="Toggle navigation menu"
        >
          {isMobileMenuOpen ? <X className="w-5 h-5 text-slate-800" /> : <Menu className="w-5 h-5 text-slate-800" />}
        </button>

        <div className="relative w-full">
          <Search className="w-3.5 h-3.5 md:w-4 md:h-4 text-slate-400 absolute left-2.5 md:left-3 top-1/2 -translate-y-1/2" />
          <input
            type="text"
            placeholder="Search threats, IOCs... (Ctrl+K)"
            className="w-full bg-slate-50 border border-slate-200 rounded-lg pl-8 md:pl-9 pr-2 md:pr-10 py-1.5 text-xs text-slate-800 placeholder-slate-400 focus:outline-none focus:ring-1 focus:ring-blue-500 focus:bg-white transition-all font-mono"
          />
          <kbd className="hidden md:inline absolute right-2.5 top-1/2 -translate-y-1/2 text-[10px] bg-slate-200/80 text-slate-500 px-1.5 py-0.5 rounded font-mono">
            ⌘K
          </kbd>
        </div>
      </div>

      {/* Center Status Pills */}
      <div className="hidden xl:flex items-center gap-3 text-xs font-medium text-slate-600">
        <div className="flex items-center gap-1.5 px-2.5 py-1 rounded-full bg-emerald-50 border border-emerald-200 text-emerald-700">
          <span className="w-2 h-2 rounded-full bg-emerald-500 animate-ping" />
          <span>Demo Lab (Connected)</span>
        </div>

        <div className="flex items-center gap-1.5 px-2.5 py-1 rounded-full bg-slate-100 border border-slate-200 text-slate-600">
          <Clock className="w-3.5 h-3.5 text-slate-500" />
          <span>Last 24 Hours</span>
        </div>

        <div className="flex items-center gap-1.5 px-2.5 py-1 rounded-full bg-blue-50 border border-blue-200 text-blue-700">
          <Radio className="w-3.5 h-3.5 text-blue-500" />
          <span>5 Sources Active</span>
        </div>

        {currentUser && (
          <div className="flex items-center gap-1 px-2.5 py-1 rounded-full bg-slate-100 border border-slate-200 text-slate-700 font-mono text-[11px]">
            <MapPin className="w-3 h-3 text-emerald-600" />
            <span className="truncate max-w-[140px]">{currentUser.login_city.split('(')[0].trim()}</span>
          </div>
        )}
      </div>

      {/* Right User & AI Chatbot Action */}
      <div className="flex items-center gap-2 md:gap-3">
        {/* Prominent AI Agent Chatbot LIVE Button */}
        <button
          onClick={onToggleChat}
          className={`flex items-center gap-1.5 md:gap-2 px-2.5 md:px-3.5 py-1.5 rounded-xl font-bold text-xs transition-all shadow-md cursor-pointer ${
            isChatOpen
              ? 'bg-purple-700 text-white shadow-purple-900/30 ring-2 ring-purple-400'
              : 'bg-gradient-to-r from-blue-600 via-indigo-600 to-purple-600 hover:from-blue-500 hover:to-purple-500 text-white shadow-indigo-600/20'
          }`}
          title="Open SentinelAI Live SOC Assistant Chatbot"
        >
          <div className="relative">
            <BrainCircuit className="w-4 h-4" />
            <span className="w-2 h-2 rounded-full bg-emerald-400 absolute -top-0.5 -right-0.5 animate-pulse" />
          </div>
          <span className="font-semibold tracking-tight hidden sm:inline">AI Agent Chatbot</span>
          <span className="font-semibold tracking-tight sm:hidden">AI SOC</span>
          <span className="text-[9px] px-1.5 py-0.5 rounded bg-white/20 font-mono uppercase font-black tracking-wider text-emerald-200">
            LIVE
          </span>
        </button>

        <button className="relative p-1.5 text-slate-500 hover:text-slate-800 hover:bg-slate-100 rounded-lg transition-colors hidden sm:block">
          <Bell className="w-4 h-4" />
          <span className="absolute top-1 right-1 w-2 h-2 rounded-full bg-rose-500" />
        </button>

        {/* Authenticated User Profile Pill */}
        <div className="flex items-center gap-1.5 md:gap-2.5 pl-1.5 md:pl-2 border-l border-slate-200">
          <div className="w-7 h-7 md:w-8 md:h-8 rounded-lg bg-gradient-to-tr from-blue-700 to-indigo-600 flex items-center justify-center text-white text-[10px] md:text-[11px] font-black shadow-sm font-mono shrink-0">
            {currentUser ? currentUser.full_name.split(' ').map((n) => n[0]).join('') : 'SOC'}
          </div>
          <div className="text-left hidden md:block">
            <p className="text-xs font-bold text-slate-900 leading-tight">
              {currentUser ? currentUser.full_name : 'Pushkar Patade'}
            </p>
            <div className="flex items-center gap-1.5 mt-0.5">
              <span
                className={`text-[9px] font-mono font-bold px-1.5 py-0.2 rounded border ${roleBadgeColor}`}
              >
                {currentUser ? currentUser.role : 'SOC_ADMIN'}
              </span>
              <span className="text-[10px] text-slate-400 font-mono hidden lg:inline">
                {currentUser?.role === 'SOC_ADMIN' ? '(Full Control)' : currentUser?.role === 'SENIOR_ANALYST' ? '(Tier-2)' : '(Viewer)'}
              </span>
            </div>
          </div>

          {onLogout && (
            <button
              onClick={onLogout}
              className="p-1 md:p-1.5 text-slate-400 hover:text-rose-600 hover:bg-rose-50 rounded-lg transition-colors cursor-pointer"
              title="Sign Out (Lock Session)"
            >
              <LogOut className="w-4 h-4" />
            </button>
          )}
        </div>
      </div>
    </header>
  );
};
