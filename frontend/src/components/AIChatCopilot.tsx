import React, { useState, useRef, useEffect } from 'react';
import axios from 'axios';
import { BrainCircuit, Send, X, Bot, User, Copy, Check, RotateCcw, Sparkles } from 'lucide-react';
import ReactMarkdown from 'react-markdown';

import { API_BASE } from '../config';

interface Message {
  role: 'ai' | 'user';
  text: string;
  time?: string;
}

interface AIChatCopilotProps {
  isOpen: boolean;
  onToggle: () => void;
  onClose: () => void;
}

const getCurrentTime = () => {
  const d = new Date();
  return d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
};

const INITIAL_GREETING: Message = {
  role: 'ai',
  text: "Hi there! 👋 I am **SentinelAI**, your Autonomous SOC Copilot.\n\nI'm actively monitoring live telemetry from **Suricata NIDS** (network sensors) and **Wazuh EDR** (endpoint agent). How can I assist your security operations today?\n\nYou can ask me anything, such as:\n- 🚨 *\"What are the latest threats detected?\"*\n- 🔍 *\"Explain the brute force attack\"*\n- 🛡️ *\"How do I quarantine an attacker IP?\"*\n- 📋 *\"Show me containment playbooks\"*",
  time: getCurrentTime()
};

export const AIChatCopilot: React.FC<AIChatCopilotProps> = ({ isOpen, onToggle, onClose }) => {
  const [messages, setMessages] = useState<Message[]>([INITIAL_GREETING]);
  const [input, setInput] = useState('');
  const [isTyping, setIsTyping] = useState(false);
  const [copiedIdx, setCopiedIdx] = useState<number | null>(null);
  const messagesEndRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    if (isOpen) {
      messagesEndRef.current?.scrollIntoView({ behavior: 'smooth' });
    }
  }, [messages, isOpen]);

  // Smooth typewriter streaming animation for human-friendly feel
  const streamAiResponse = async (fullText: string) => {
    const timeStr = getCurrentTime();
    
    // For very short greetings (< 120 chars), display immediately
    if (fullText.length < 120) {
      setMessages(prev => [...prev, { role: 'ai', text: fullText, time: timeStr }]);
      return;
    }

    // Otherwise progressively reveal chunks for a snappy, human-like typing effect
    setMessages(prev => [...prev, { role: 'ai', text: '', time: timeStr }]);
    
    let current = '';
    const chunkSize = fullText.length > 500 ? 8 : 4;
    for (let i = 0; i < fullText.length; i += chunkSize) {
      current += fullText.slice(i, i + chunkSize);
      setMessages(prev => {
        const copy = [...prev];
        const lastIdx = copy.length - 1;
        if (lastIdx >= 0 && copy[lastIdx].role === 'ai') {
          copy[lastIdx] = { ...copy[lastIdx], text: current };
        }
        return copy;
      });
      await new Promise(r => setTimeout(r, 10));
    }
  };

  const handleSend = async (messageText?: string) => {
    const textToSend = (messageText || input).trim();
    if (!textToSend || isTyping) return;

    const userMsg: Message = { role: 'user', text: textToSend, time: getCurrentTime() };
    const updatedMessages = [...messages, userMsg];
    setMessages(updatedMessages);
    if (!messageText) setInput('');
    setIsTyping(true);

    try {
      // Pass previous 6 messages for context & memory
      const historyPayload = messages.slice(-6).map(m => ({
        role: m.role,
        text: m.text
      }));

      const res = await axios.post(`${API_BASE}/events/chat`, {
        message: textToSend,
        history: historyPayload
      });

      const aiReply = res.data.response || "I didn't receive an answer from the agent. Please try again.";
      await streamAiResponse(aiReply);
    } catch (err) {
      console.error(err);
      setMessages(prev => [
        ...prev,
        {
          role: 'ai',
          text: "⚠️ *Error connecting to SentinelAI Copilot service. Please check your network connection and backend status.*",
          time: getCurrentTime()
        }
      ]);
    } finally {
      setIsTyping(false);
    }
  };

  const handleCopy = (text: string, idx: number) => {
    navigator.clipboard.writeText(text);
    setCopiedIdx(idx);
    setTimeout(() => setCopiedIdx(null), 2000);
  };

  const handleResetChat = () => {
    setMessages([{ ...INITIAL_GREETING, time: getCurrentTime() }]);
  };

  const quickPrompts = [
    "👋 Say Hi",
    "🚨 What are the latest threats?",
    "🛡️ Who attacked us?",
    "🔒 How do I quarantine an IP?",
    "📚 Containment Playbooks"
  ];

  return (
    <>
      {/* Floating Trigger Button (Bottom-Right) */}
      {!isOpen && (
        <button
          onClick={onToggle}
          className="fixed bottom-4 right-4 sm:bottom-6 sm:right-6 z-40 flex items-center gap-2.5 px-4 py-3 rounded-full bg-gradient-to-r from-blue-600 via-indigo-600 to-purple-600 hover:from-blue-500 hover:to-purple-500 text-white font-bold text-xs shadow-2xl shadow-purple-900/40 border border-white/20 transition-all hover:scale-105 cursor-pointer select-none"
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
        <div className="fixed bottom-3 right-3 left-3 sm:left-auto sm:right-6 sm:bottom-6 z-50 sm:w-[460px] h-[85vh] sm:h-[620px] max-h-[calc(100vh-2rem)] bg-white rounded-2xl shadow-2xl border border-slate-200 flex flex-col overflow-hidden animate-in fade-in slide-in-from-bottom-5 duration-200 font-sans">
          
          {/* Header */}
          <div className="px-4 py-3 bg-slate-950 text-white flex items-center justify-between shrink-0 select-none">
            <div className="flex items-center gap-2.5">
              <div className="w-8 h-8 rounded-lg bg-gradient-to-tr from-blue-600 via-indigo-600 to-purple-600 flex items-center justify-center shadow-sm">
                <BrainCircuit className="w-4 h-4 text-white" />
              </div>
              <div>
                <h3 className="text-xs font-bold leading-tight flex items-center gap-1.5">
                  SentinelAI SOC Copilot
                  <span className="w-1.5 h-1.5 rounded-full bg-emerald-400 animate-pulse" />
                </h3>
                <p className="text-[10px] text-slate-400 font-mono flex items-center gap-1">
                  <Sparkles className="w-2.5 h-2.5 text-purple-400" />
                  Groq Qwen-2.5-27B &bull; Context Aware
                </p>
              </div>
            </div>

            <div className="flex items-center gap-1">
              <button
                onClick={handleResetChat}
                className="p-1.5 text-slate-400 hover:text-white hover:bg-slate-800 rounded-lg transition-colors cursor-pointer"
                title="Restart conversation"
              >
                <RotateCcw className="w-3.5 h-3.5" />
              </button>
              <button
                onClick={onClose}
                className="p-1.5 text-slate-400 hover:text-white hover:bg-slate-800 rounded-lg transition-colors cursor-pointer"
                title="Close chat"
              >
                <X className="w-4 h-4" />
              </button>
            </div>
          </div>

          {/* Messages Container */}
          <div className="flex-1 p-3.5 sm:p-4 overflow-y-auto space-y-3.5 bg-slate-50/60 text-xs">
            {messages.map((m, idx) => (
              <div
                key={idx}
                className={`flex gap-2.5 group ${m.role === 'user' ? 'justify-end' : 'justify-start'}`}
              >
                {m.role === 'ai' && (
                  <div className="w-6 h-6 rounded-md bg-purple-100 text-purple-700 flex items-center justify-center shrink-0 mt-0.5 shadow-sm">
                    <Bot className="w-3.5 h-3.5" />
                  </div>
                )}
                
                <div className={`relative max-w-[85%] ${m.role === 'user' ? 'items-end' : 'items-start'} flex flex-col`}>
                  <div
                    className={`rounded-2xl px-3.5 py-2.5 leading-relaxed prose prose-sm ${
                      m.role === 'user'
                        ? 'bg-gradient-to-r from-blue-600 to-indigo-600 text-white rounded-tr-none font-medium shadow-sm'
                        : 'bg-white text-slate-800 border border-slate-200 shadow-sm rounded-tl-none font-sans'
                    }`}
                  >
                    <ReactMarkdown>{m.text}</ReactMarkdown>
                  </div>

                  <div className="flex items-center gap-1.5 mt-1 px-1 text-[10px] text-slate-400 font-mono">
                    {m.time && <span>{m.time}</span>}
                    {m.role === 'ai' && m.text && (
                      <button
                        onClick={() => handleCopy(m.text, idx)}
                        className="opacity-0 group-hover:opacity-100 transition-opacity hover:text-slate-700 cursor-pointer flex items-center gap-0.5 ml-1"
                        title="Copy message"
                      >
                        {copiedIdx === idx ? (
                          <>
                            <Check className="w-2.5 h-2.5 text-emerald-600" />
                            <span className="text-[9px] text-emerald-600">Copied</span>
                          </>
                        ) : (
                          <>
                            <Copy className="w-2.5 h-2.5" />
                            <span className="text-[9px]">Copy</span>
                          </>
                        )}
                      </button>
                    )}
                  </div>
                </div>

                {m.role === 'user' && (
                  <div className="w-6 h-6 rounded-md bg-blue-100 text-blue-700 flex items-center justify-center shrink-0 mt-0.5 shadow-sm">
                    <User className="w-3.5 h-3.5" />
                  </div>
                )}
              </div>
            ))}

            {isTyping && (
              <div className="flex items-center gap-2 text-slate-500 font-mono text-[11px] p-2.5 bg-white rounded-xl border border-slate-200 w-fit shadow-sm animate-pulse">
                <span className="w-2 h-2 rounded-full bg-purple-500 animate-ping" />
                <span>SentinelAI is analyzing telemetry...</span>
              </div>
            )}
            <div ref={messagesEndRef} />
          </div>

          {/* Quick Prompts */}
          <div className="p-2 border-t border-slate-100 bg-white flex gap-1.5 overflow-x-auto text-[10px] font-mono shrink-0 select-none">
            {quickPrompts.map((p, idx) => (
              <button
                key={idx}
                onClick={() => handleSend(p.replace(/^[^\w]+/, '').trim())}
                className="whitespace-nowrap px-2.5 py-1 rounded-full bg-slate-100 hover:bg-blue-50 hover:text-blue-600 hover:border-blue-200 border border-transparent text-slate-600 transition-all cursor-pointer"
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
              className="flex-1 text-xs bg-slate-50 border border-slate-200 rounded-xl px-3 py-2 text-slate-800 placeholder-slate-400 focus:outline-none focus:ring-1 focus:ring-blue-500 focus:bg-white font-mono transition-all"
            />
            <button
              type="submit"
              disabled={!input.trim() || isTyping}
              className="p-2 rounded-xl bg-blue-600 hover:bg-blue-500 text-white disabled:opacity-40 transition-colors cursor-pointer shrink-0"
              title="Send message (Enter)"
            >
              <Send className="w-3.5 h-3.5" />
            </button>
          </form>

        </div>
      )}
    </>
  );
};
