import { useEffect, useMemo, useState } from 'react';
import { ArrowDownToLine, ArrowUpFromLine } from 'lucide-react';
import { TRANSLATIONS, type Locale } from './lib/i18n';
import { isValidCode12, parseCode12 } from './lib/protocol';
import { SendPanel } from './components/SendPanel';
import { ReceivePanel } from './components/ReceivePanel';

type ActiveMode = 'send' | 'receive';

function readInitialCodeFromUrl(): string {
  if (typeof window === 'undefined') return '';
  const params = new URLSearchParams(window.location.search);
  const raw = params.get('code') ?? '';
  const digits = parseCode12(raw);
  return isValidCode12(digits) ? digits : '';
}

export default function App() {
  const initialCode = useMemo(() => readInitialCodeFromUrl(), []);
  const [mode, setMode] = useState<ActiveMode>(initialCode ? 'receive' : 'send');

  const [locale, setLocale] = useState<Locale>(() => {
    if (typeof window === 'undefined') return 'vi';
    const saved = window.localStorage.getItem('sendfile_lang');
    return saved === 'en' || saved === 'vi' ? saved : 'vi';
  });

  useEffect(() => {
    document.documentElement.classList.add('dark');
  }, []);

  useEffect(() => {
    document.documentElement.lang = locale;
    try {
      window.localStorage.setItem('sendfile_lang', locale);
    } catch {
      // Ignore storage errors
    }
  }, [locale]);

  const t = TRANSLATIONS[locale];

  return (
    <div className="min-h-screen flex flex-col bg-[#0B0F17] text-slate-100">
      {/* Minimal Header: Brand + VI/EN Switch Only */}
      <header className="border-b border-slate-800/80">
        <div className="max-w-2xl mx-auto px-4 sm:px-6 h-14 flex items-center justify-between gap-4">
          <span className="text-lg font-bold tracking-tight font-display text-white whitespace-nowrap shrink-0">
            {t.brand}
          </span>

          <button
            type="button"
            onClick={() => setLocale((prev) => (prev === 'vi' ? 'en' : 'vi'))}
            aria-label={t.switchLangLabel}
            className="min-h-[38px] px-3 py-1.5 text-xs font-semibold font-mono text-slate-200 border border-slate-700/90 rounded-lg hover:bg-slate-800/80 transition-colors focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-teal-500 whitespace-nowrap shrink-0 cursor-pointer"
          >
            {locale === 'vi' ? 'EN' : 'VI'}
          </button>
        </div>
      </header>

      {/* Pure Centered Send / Receive Workspace */}
      <main className="flex-1 flex items-center justify-center px-4 sm:px-6 py-8 sm:py-12">
        <section className="w-full max-w-2xl bg-[#111827] border border-slate-800 rounded-2xl overflow-hidden">
          <div
            role="tablist"
            aria-label={t.transferDirectionLabel}
            className="grid grid-cols-2 border-b border-slate-800 bg-slate-900/60"
          >
            <button
              type="button"
              role="tab"
              aria-selected={mode === 'send'}
              onClick={() => setMode('send')}
              className={`flex items-center justify-center gap-2 min-h-[52px] px-4 text-sm font-semibold transition-colors whitespace-nowrap shrink-0 cursor-pointer border-b-2 ${
                mode === 'send'
                  ? 'border-teal-500 text-teal-400 bg-[#111827]'
                  : 'border-transparent text-slate-400 hover:text-slate-200'
              }`}
            >
              <ArrowUpFromLine className="w-4 h-4" aria-hidden="true" />
              <span>{t.tabSend}</span>
            </button>

            <button
              type="button"
              role="tab"
              aria-selected={mode === 'receive'}
              onClick={() => setMode('receive')}
              className={`flex items-center justify-center gap-2 min-h-[52px] px-4 text-sm font-semibold transition-colors whitespace-nowrap shrink-0 cursor-pointer border-b-2 ${
                mode === 'receive'
                  ? 'border-teal-500 text-teal-400 bg-[#111827]'
                  : 'border-transparent text-slate-400 hover:text-slate-200'
              }`}
            >
              <ArrowDownToLine className="w-4 h-4" aria-hidden="true" />
              <span>{t.tabReceive}</span>
            </button>
          </div>

          <div className="p-5 sm:p-7">
            {mode === 'send' ? (
              <SendPanel t={t} />
            ) : (
              <ReceivePanel t={t} initialCode={initialCode} />
            )}
          </div>
        </section>
      </main>

      <footer className="py-5 text-center">
        <span className="text-xs text-slate-500">MIT License</span>
      </footer>
    </div>
  );
}
