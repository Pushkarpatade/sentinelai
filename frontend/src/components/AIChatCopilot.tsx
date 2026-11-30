import React, { useState, useRef, useEffect } from 'react';
import axios from 'axios';
import { BrainCircuit, Send, X, Bot, User } from 'lucide-react';
import ReactMarkdown from 'react-markdown';

import { API_BASE } from '../config';

interface Message {
  role: 'ai' | 'user';
  text: string;
}

interface AIChatCopilotProps {
  isOpen: boolean;
  onToggle: () => void;
  onClose: () => void;
}

export const AIChatCopilot: React.FC<AIChatCopilotProps> = ({ isOpen, onToggle, onClose }) => {
  const [messages, setMessages] = useState<Message[]>([
    {
      role: 'ai',
      text: "Hello Analyst! 👋 I am your **SentinelAI SOC Copilot**, powered by LangGraph, Groq Qwen-2.5-27B, and Qdrant Cloud. I am actively monitoring live Wazuh & Suricata telemetry.\n\nHow can I assist your investigation today?"
    }
  ]);
  const [input, setInput] = useState('');
  const [isTyping, setIsTyping] = useState(false);
  const messagesEndRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    if (isOpen) {
      messagesEndRef.current?.scrollIntoView({ behavior: 'smooth' });
    }
  }, [messages, isOpen]);

  const handleSend = async (messageText?: string) => {
    const textToSend = messageText || input;
    if (!textToSend.trim() || isTyping) return;

    const userMsg: Message = { role: 'user', text: textToSend };
    setMessages(prev => [...prev, userMsg]);
    if (!messageText) setInput('');
    setIsTyping(true);

    try {
      const res = await axios.post(`${API_BASE}/events/chat`, { message: textToSend });
      const aiReply = res.data.response || "No response received from agent.";
      setMessages(prev => [...prev, { role: 'ai', text: aiReply }]);
    } catch (err) {
      console.error(err);
      setMessages(prev => [...prev, { 
        role: 'ai', 
        text: "⚠️ *Error connecting to SOC AI Copilot service. Please ensure the backend server is running on port 8000.*" 
      }]);
    } finally {
      setIsTyping(false);
    }
  };

  const quickPrompts = [
    "What are the latest threats detected?",
    "Explain the Windows Event 4625 brute force attack",
    "What is the containment playbook for UDP floods?",
    "How does Zero-Trust quarantine work?"
  ];

  return (
    <>
      {/* Floating Trigger Button (Bottom-Right) */}
      {!isOpen && (
        <button
          onClick={onToggle}
          className="fixed bottom-6 right-6 z-40 flex items-center gap-2.5 px-4 py-3 rounded-full bg-gradient-to-r from-blue-600 via-indigo-600 to-purple-600 hover:from-blue-500 hover:to-purple-500 text-white font-bold text-xs shadow-2xl shadow-purple-900/40 border border-white/20 transition-all hover:scale-105 cursor-pointer select-none"
        >
          <div className="relative">
            <BrainCircuit className="w-4 h-4 text-white" />
            <span className="absolute -top-1 -right-1 w-2 h-2 rounded-full bg-emerald-400 animate-ping" />
          </div>
          <span>AI SOC Copilot</span>
          <span className="text-[10px] px-1.5 py-0.5 rounded bg-white/20 font-mono font-bold">LIVE</span>
        </button>
      )}

      {/* Expanded Floating Chat Panel */}
      {isOpen && (
        <div className="fixed bottom-6 right-6 z-50 w-[440px] max-w-[calc(100vw-2rem)] h-[600px] max-h-[calc(100vh-4rem)] bg-white rounded-2xl shadow-2xl border border-slate-200 flex flex-col overflow-hidden animate-in fade-in slide-in-from-bottom-5 duration-200">
          
          {/* Header */}
          <div className="px-4 py-3 bg-slate-950 text-white flex items-center justify-between shrink-0 select-none">
            <div className="flex items-center gap-2.5">
              <div className="w-7 h-7 rounded-lg bg-gradient-to-tr from-blue-600 to-purple-600 flex items-center justify-center">
                <BrainCircuit className="w-4 h-4 text-white" />
              </div>
              <div>
                <h3 className="text-xs font-bold leading-tight flex items-center gap-1.5">
                  SentinelAI SOC Copilot
                  <span className="w-1.5 h-1.5 rounded-full bg-emerald-400 animate-pulse" />
                </h3>
                <p className="text-[10px] text-slate-400 font-mono">Groq Qwen-2.5-27B &bull; Qdrant Cloud</p>
              </div>
            </div>

            <button
              onClick={onClose}
              className="p-1 text-slate-400 hover:text-white rounded-lg transition-colors cursor-pointer"
            >
              <X className="w-4 h-4" />
            </button>
          </div>

          {/* Messages Container */}
          <div className="flex-1 p-4 overflow-y-auto space-y-3.5 bg-slate-50/50 text-xs">
            {messages.map((m, idx) => (
              <div
                key={idx}
                className={`flex gap-2.5 ${m.role === 'user' ? 'justify-end' : 'justify-start'}`}
              >
                {m.role === 'ai' && (
                  <div className="w-6 h-6 rounded-md bg-purple-100 text-purple-700 flex items-center justify-center shrink-0 mt-0.5 shadow-sm">
                    <Bot className="w-3.5 h-3.5" />
                  </div>
                )}
                
                <div
                  className={`max-w-[85%] rounded-xl px-3.5 py-2.5 leading-relaxed prose prose-sm ${
                    m.role === 'user'
                      ? 'bg-blue-600 text-white rounded-tr-none font-medium'
                      : 'bg-white text-slate-800 border border-slate-200 shadow-sm rounded-tl-none font-sans'
                  }`}
                >
                  <ReactMarkdown>{m.text}</ReactMarkdown>
                </div>

                {m.role === 'user' && (
                  <div className="w-6 h-6 rounded-md bg-blue-100 text-blue-700 flex items-center justify-center shrink-0 mt-0.5 shadow-sm">
                    <User className="w-3.5 h-3.5" />
                  </div>
                )}
              </div>
            ))}

            {isTyping && (
              <div className="flex items-center gap-2 text-slate-500 font-mono text-[11px] p-2.5 bg-white rounded-lg border border-slate-200 w-fit shadow-sm">
                <span className="w-2 h-2 rounded-full bg-purple-500 animate-pulse" />
                <span>AI Copilot is reasoning over telemetry...</span>
              </div>
            )}
            <div ref={messagesEndRef} />
          </div>

          {/* Quick Prompts */}
          <div className="p-2 border-t border-slate-100 bg-white flex gap-1.5 overflow-x-auto text-[10px] font-mono shrink-0 select-none">
            {quickPrompts.map((p, idx) => (
              <button
                key={idx}
                onClick={() => handleSend(p)}
                className="whitespace-nowrap px-2.5 py-1 rounded-full bg-slate-100 hover:bg-slate-200 text-slate-600 transition-colors cursor-pointer"
              >
                {p}
              </button>
            ))}
          </div>

          {/* Input Box */}
          <form
            onSubmit={(e) => {
              e.preventDefault();
              handleSend();
            }}
            className="p-3 bg-white border-t border-slate-200 flex items-center gap-2 shrink-0"
          >
            <input
              type="text"
              value={input}
              onChange={(e) => setInput(e.target.value)}
              placeholder="Ask SentinelAI Copilot anything about live threats..."
              className="flex-1 text-xs bg-slate-50 border border-slate-200 rounded-lg px-3 py-2 text-slate-800 placeholder-slate-400 focus:outline-none focus:ring-1 focus:ring-blue-500 focus:bg-white font-mono"
            />
            <button
              type="submit"
              disabled={!input.trim() || isTyping}
              className="p-2 rounded-lg bg-blue-600 hover:bg-blue-500 text-white disabled:opacity-40 transition-colors cursor-pointer shrink-0"
            >
              <Send className="w-3.5 h-3.5" />
            </button>
          </form>

        </div>
      )}
    </>
  );
};
