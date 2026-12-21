import { useCallback, useEffect, useRef, useState } from 'react';
import {
  AlertCircle,
  ArrowDownToLine,
  Check,
  CheckCircle2,
  Copy,
  Eye,
  EyeOff,
  Lock,
  RefreshCw,
} from 'lucide-react';
import {
  formatBytes,
  formatCode12,
  isValidCode12,
  parseCode12,
  sanitizeFilename,
  type TransferMeta,
} from '../lib/protocol';
import {
  startReceiverSession,
  triggerHaptic,
  type ReceiverSessionHandle,
  type TransferProgress,
} from '../lib/relayClient';
import type { Translations } from '../lib/i18n';
import { TransferProgressView } from './TransferProgressView';

type ReceivePhase = 'entry' | 'connecting' | 'unlock' | 'streaming' | 'complete' | 'error';

interface ReceivePanelProps {
  t: Translations;
  initialCode?: string;
}

export function ReceivePanel({ t, initialCode = '' }: ReceivePanelProps) {
  const [codeInput, setCodeInput] = useState(() => formatCode12(initialCode));
  const [phase, setPhase] = useState<ReceivePhase>('entry');
  const [meta, setMeta] = useState<TransferMeta | null>(null);
  const [hasPassword, setHasPassword] = useState(false);

  const [unlockPassword, setUnlockPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [unlocking, setUnlocking] = useState(false);
  const [passwordError, setPasswordError] = useState<string | null>(null);

  const [progress, setProgress] = useState<TransferProgress>({
    bytesTransferred: 0,
    totalBytes: 0,
    chunksDone: 0,
    totalChunks: 0,
    percent: 0,
    speedBytesPerSec: 0,
  });

  const [receivedText, setReceivedText] = useState<string | null>(null);
  const [downloadUrl, setDownloadUrl] = useState<string | null>(null);
  const [copiedText, setCopiedText] = useState(false);
  const [validationError, setValidationError] = useState<string | null>(null);
  const [errorMessage, setErrorMessage] = useState('');

  const sessionRef = useRef<ReceiverSessionHandle | null>(null);
  const autoJoinedRef = useRef(false);

  // Clean up Object URL & socket on unmount
  useEffect(() => {
    return () => {
      sessionRef.current?.cancel();
      sessionRef.current = null;
    };
  }, []);

  useEffect(() => {
    return () => {
      if (downloadUrl) {
        URL.revokeObjectURL(downloadUrl);
      }
    };
  }, [downloadUrl]);

  const beginJoin = useCallback(
    (rawCode: string) => {
      const digits = parseCode12(rawCode);
      if (!isValidCode12(digits)) {
        setValidationError(t.invalidCodeError);
        return;
      }

      setValidationError(null);
      setPasswordError(null);
      setErrorMessage('');
      setReceivedText(null);
      setDownloadUrl((prev) => {
        if (prev) URL.revokeObjectURL(prev);
        return null;
      });

      sessionRef.current?.cancel();
      setPhase('connecting');

      const handle = startReceiverSession(digits, {
        onSessionInfo: (infoMeta, needsPassword) => {
          setMeta(infoMeta);
          setHasPassword(needsPassword);
          setProgress({
            bytesTransferred: 0,
            totalBytes: infoMeta.size,
            chunksDone: 0,
            totalChunks: infoMeta.totalChunks,
            percent: 0,
            speedBytesPerSec: 0,
          });

          if (needsPassword) {
            setPhase('unlock');
          } else {
            setPhase('streaming');
            void handle.unlockAndStart();
          }
        },
        onMetaDecrypted: (realMeta) => {
          setMeta(realMeta);
          setProgress({
            bytesTransferred: 0,
            totalBytes: realMeta.size,
            chunksDone: 0,
            totalChunks: realMeta.totalChunks,
            percent: 0,
            speedBytesPerSec: 0,
          });
        },
        onProgress: (p) => {
          setPhase('streaming');
          setProgress(p);
        },
        onComplete: (result) => {
          sessionRef.current = null;
          if (result.kind === 'text') {
            setReceivedText(result.text);
          } else {
            const url = URL.createObjectURL(result.blob);
            setDownloadUrl(url);
          }
          setPhase('complete');
        },
        onError: (errCode, msg) => {
          sessionRef.current = null;
          const localized =
            errCode === 'SESSION_NOT_FOUND'
              ? t.errNotFound
              : errCode === 'NAT_BLOCKED'
                ? t.errNatBlocked
                : errCode === 'AUTH_FAILED'
                  ? t.wrongPassword
                  : errCode === 'SESSION_BUSY'
                    ? t.errBusy
                    : errCode === 'SESSION_EXPIRED'
                      ? t.errExpired
                      : errCode === 'RATE_LIMITED'
                        ? t.errRateLimited
                        : errCode === 'PEER_DISCONNECTED'
                          ? t.peerDisconnected
                          : errCode === 'WS_ERROR' || errCode === 'WS_CLOSED'
                            ? t.wsError
                            : msg;
          setErrorMessage(localized);
          setPhase('error');
        },
      });

      sessionRef.current = handle;
    },
    [
      t.errBusy,
      t.errExpired,
      t.errNatBlocked,
      t.errNotFound,
      t.errRateLimited,
      t.invalidCodeError,
      t.peerDisconnected,
      t.wrongPassword,
      t.wsError,
    ]
  );

  // Auto-connect once when opened via QR / ?code=XXXXXXXXXXXX URL
  useEffect(() => {
    const clean = parseCode12(initialCode);
    if (isValidCode12(clean) && !autoJoinedRef.current) {
      autoJoinedRef.current = true;
      setCodeInput(formatCode12(clean));
      beginJoin(clean);
    }
  }, [initialCode, beginJoin]);

  const handleJoinSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    beginJoin(codeInput);
  };

  const handleUnlockSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!unlockPassword.trim()) {
      setPasswordError(t.wrongPassword);
      return;
    }
    setPasswordError(null);
    setUnlocking(true);
    try {
      const ok = await sessionRef.current?.unlockAndStart(unlockPassword);
      if (ok) {
        setPhase('streaming');
      } else {
        setPasswordError(t.wrongPassword);
        triggerHaptic([30, 30]);
      }
    } finally {
      setUnlocking(false);
    }
  };

  const handleCancel = () => {
    sessionRef.current?.cancel();
    sessionRef.current = null;
    setPhase('entry');
    setMeta(null);
    setUnlockPassword('');
    setPasswordError(null);
  };

  const handleReset = () => {
    sessionRef.current?.cancel();
    sessionRef.current = null;
    setCodeInput('');
    setMeta(null);
    setUnlockPassword('');
    setPasswordError(null);
    setValidationError(null);
    setErrorMessage('');
    setReceivedText(null);
    setDownloadUrl((prev) => {
      if (prev) URL.revokeObjectURL(prev);
      return null;
    });
    setPhase('entry');

    // Clean ?code= from URL without page reload
    if (typeof window !== 'undefined' && window.location.search.includes('code=')) {
      const url = new URL(window.location.href);
      url.searchParams.delete('code');
      window.history.replaceState({}, '', url.pathname + url.search + url.hash);
    }
  };

  const handleCopyReceivedText = async () => {
    if (receivedText === null) return;
    try {
      await navigator.clipboard.writeText(receivedText);
      triggerHaptic(10);
      setCopiedText(true);
      setTimeout(() => setCopiedText(false), 1800);
    } catch {
      // Ignore if clipboard unavailable
    }
  };

  if (phase === 'connecting') {
    return (
      <div className="py-10 flex flex-col items-center justify-center gap-4 text-center">
        <div
          className="h-7 w-7 rounded-full border-2 border-slate-200 dark:border-slate-700 border-t-teal-600 animate-spin"
          aria-hidden="true"
        />
        <p className="text-sm font-medium text-slate-700 dark:text-slate-300">{t.connecting}</p>
        <button
          type="button"
          onClick={handleCancel}
          className="px-4 py-2 text-xs font-medium text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100 cursor-pointer"
        >
          {t.cancelTransfer}
        </button>
      </div>
    );
  }

  if (phase === 'unlock' && meta) {
    return (
      <form onSubmit={handleUnlockSubmit} className="space-y-6" noValidate>
        <div className="flex items-start gap-3">
          <Lock className="w-5 h-5 text-teal-600 dark:text-teal-400 shrink-0 mt-0.5" aria-hidden="true" />
          <div>
            <h2 className="text-xl font-semibold text-slate-900 dark:text-slate-50">
              {t.unlockTitle}
            </h2>
            <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">{t.unlockSubtitle}</p>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1 text-xs text-slate-500 dark:text-slate-400 font-mono tabular-nums border-y border-slate-200 dark:border-slate-800 py-3">
          {meta.protocolVersion === 3 ? (
            <span className="font-sans font-medium text-teal-700 dark:text-teal-400">
              {t.encryptedLabel}
            </span>
          ) : (
            <>
              <span className="font-sans font-medium text-slate-800 dark:text-slate-200">
                {meta.name}
              </span>
              <span aria-hidden="true">·</span>
              <span>{formatBytes(meta.size)}</span>
              <span aria-hidden="true">·</span>
              <span className="font-sans text-teal-700 dark:text-teal-400">{t.encryptedLabel}</span>
            </>
          )}
        </div>

        <div className="space-y-2 max-w-md">
          <label
            htmlFor="receive-decrypt-password"
            className="block text-sm font-medium text-slate-800 dark:text-slate-200"
          >
            {t.unlockPasswordLabel}
          </label>
          <div className="relative">
            <input
              id="receive-decrypt-password"
              type={showPassword ? 'text' : 'password'}
              value={unlockPassword}
              onChange={(e) => {
                setUnlockPassword(e.target.value);
                setPasswordError(null);
              }}
              placeholder={t.passwordPlaceholder}
              autoFocus
              className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3.5 py-2.5 pr-10 text-sm text-slate-900 dark:text-slate-100 placeholder:text-slate-400 focus:border-teal-600 focus:outline-none focus:ring-2 focus:ring-teal-600/20"
            />
            <button
              type="button"
              onClick={() => setShowPassword((prev) => !prev)}
              aria-label={showPassword ? 'Hide password' : 'Show password'}
              className="absolute right-2.5 top-1/2 -translate-y-1/2 p-1.5 text-slate-500 hover:text-slate-800 dark:text-slate-400 dark:hover:text-slate-200 cursor-pointer"
            >
              {showPassword ? (
                <EyeOff className="w-4 h-4" aria-hidden="true" />
              ) : (
                <Eye className="w-4 h-4" aria-hidden="true" />
              )}
            </button>
          </div>
          {passwordError && (
            <p role="alert" className="text-sm font-medium text-red-700 dark:text-red-400">
              {passwordError}
            </p>
          )}
        </div>

        <div className="flex flex-wrap items-center justify-between gap-3">
          <button
            type="button"
            onClick={handleCancel}
            className="px-4 py-2.5 text-sm font-medium text-slate-700 dark:text-slate-300 border border-slate-300 dark:border-slate-700 rounded-lg hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors cursor-pointer"
          >
            {t.cancelTransfer}
          </button>
          <button
            type="submit"
            disabled={unlocking}
            className="px-5 py-2.5 text-sm font-semibold text-white bg-teal-600 hover:bg-teal-700 disabled:opacity-60 rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            {unlocking ? t.unlocking : t.unlockBtn}
          </button>
        </div>
      </form>
    );
  }

  if (phase === 'streaming' && meta) {
    return (
      <TransferProgressView
        title={t.streamingReceive}
        meta={meta}
        hasPassword={hasPassword}
        progress={progress}
        t={t}
        onCancel={handleCancel}
      />
    );
  }

  if (phase === 'complete' && meta) {
    return (
      <div className="space-y-5 py-2">
        <div className="flex items-start gap-3.5">
          <CheckCircle2
            className="w-6 h-6 text-emerald-600 dark:text-emerald-400 shrink-0 mt-0.5"
            aria-hidden="true"
          />
          <div className="space-y-1">
            <h2 className="text-xl font-semibold text-slate-900 dark:text-slate-50">
              {t.completeReceiveTitle}
            </h2>
            <p className="text-sm text-slate-600 dark:text-slate-400">{t.completeReceiveSub}</p>
          </div>
        </div>

        {meta.kind === 'text' && receivedText !== null ? (
          <div className="space-y-3">
            <pre
              data-testid="received-text-output"
              className="w-full max-h-72 overflow-auto rounded-xl border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-900/80 p-4 text-sm font-mono text-slate-900 dark:text-slate-100 whitespace-pre-wrap break-words"
            >
              {receivedText}
            </pre>
            <div className="flex flex-wrap items-center gap-3">
              <button
                type="button"
                onClick={handleCopyReceivedText}
                className="inline-flex items-center gap-2 px-5 py-2.5 text-sm font-semibold text-white bg-teal-600 hover:bg-teal-700 rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer"
              >
                {copiedText ? (
                  <Check className="w-4 h-4" aria-hidden="true" />
                ) : (
                  <Copy className="w-4 h-4" aria-hidden="true" />
                )}
                <span>{copiedText ? t.copied : t.copyText}</span>
              </button>
              <button
                type="button"
                onClick={handleReset}
                className="inline-flex items-center gap-2 px-4 py-2.5 text-sm font-medium text-slate-700 dark:text-slate-300 border border-slate-300 dark:border-slate-700 rounded-lg hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
              >
                <RefreshCw className="w-4 h-4" aria-hidden="true" />
                <span>{t.newTransfer}</span>
              </button>
            </div>
          </div>
        ) : (
          <div className="space-y-4">
            <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1 text-xs text-slate-500 dark:text-slate-400 font-mono tabular-nums border-y border-slate-200 dark:border-slate-800 py-3">
              <span className="font-sans font-semibold text-slate-800 dark:text-slate-200">
                {sanitizeFilename(meta.name)}
              </span>
              <span aria-hidden="true">·</span>
              <span>{formatBytes(meta.size)}</span>
              <span aria-hidden="true">·</span>
              <span className="font-sans text-emerald-700 dark:text-emerald-400">
                {t.sessionDestroyed}
              </span>
            </div>

            <div className="flex flex-wrap items-center gap-3">
              {downloadUrl && (
                <a
                  href={downloadUrl}
                  download={sanitizeFilename(meta.name)}
                  onClick={() => {
                    const urlToRevoke = downloadUrl;
                    // Allow browser download manager to consume Blob handle, then release RAM
                    setTimeout(() => {
                      URL.revokeObjectURL(urlToRevoke);
                      setDownloadUrl((curr) => (curr === urlToRevoke ? null : curr));
                    }, 3_000);
                  }}
                  className="inline-flex items-center justify-center gap-2 min-h-[44px] px-5 py-2.5 text-sm font-semibold text-white bg-teal-600 hover:bg-teal-500 rounded-lg transition-colors whitespace-nowrap shrink-0"
                >
                  <ArrowDownToLine className="w-4 h-4" aria-hidden="true" />
                  <span>{t.downloadFile}</span>
                </a>
              )}
              {!downloadUrl && (
                <span className="text-xs text-slate-400">{t.fileSavedLabel}</span>
              )}
              <button
                type="button"
                onClick={handleReset}
                className="inline-flex items-center justify-center gap-2 min-h-[44px] px-4 py-2.5 text-sm font-medium text-slate-300 border border-slate-700 rounded-lg hover:bg-slate-800 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
              >
                <RefreshCw className="w-4 h-4" aria-hidden="true" />
                <span>{t.newTransfer}</span>
              </button>
            </div>
          </div>
        )}
      </div>
    );
  }

  if (phase === 'error') {
    return (
      <div className="py-4 space-y-5">
        <div className="flex items-start gap-3.5">
          <AlertCircle
            className="w-6 h-6 text-red-600 dark:text-red-400 shrink-0 mt-0.5"
            aria-hidden="true"
          />
          <div className="space-y-1">
            <h2 className="text-lg font-semibold text-slate-900 dark:text-slate-50">
              {t.errorTitle}
            </h2>
            <p className="text-sm text-red-700 dark:text-red-300">{errorMessage}</p>
          </div>
        </div>
        <div>
          <button
            type="button"
            onClick={() => {
              setErrorMessage('');
              setPhase('entry');
            }}
            className="inline-flex items-center gap-2 px-4 py-2.5 text-sm font-medium text-white bg-slate-900 dark:bg-slate-100 dark:text-slate-900 hover:bg-slate-800 dark:hover:bg-white rounded-lg transition-colors cursor-pointer"
          >
            <RefreshCw className="w-4 h-4" aria-hidden="true" />
            <span>{t.tryAgain}</span>
          </button>
        </div>
      </div>
    );
  }

  return (
    <form onSubmit={handleJoinSubmit} className="space-y-6" noValidate>
      <div>
        <h2 className="text-xl font-semibold text-slate-900 dark:text-slate-50 tracking-tight">
          {t.receiveHeading}
        </h2>
        <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">{t.receiveSubheading}</p>
      </div>

      <div className="space-y-2 max-w-md">
        <label
          htmlFor="receive-code-input"
          className="block text-sm font-medium text-slate-800 dark:text-slate-200"
        >
          {t.codeInputLabel}
        </label>
        <input
          id="receive-code-input"
          type="text"
          inputMode="numeric"
          autoComplete="off"
          spellCheck={false}
          maxLength={14}
          value={codeInput}
          onChange={(e) => {
            setCodeInput(formatCode12(e.target.value));
            setValidationError(null);
          }}
          placeholder={t.codeInputPlaceholder}
          className="w-full rounded-xl border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-4 py-3.5 text-2xl font-mono font-semibold tracking-wider tabular-nums text-slate-900 dark:text-white placeholder:text-slate-300 dark:placeholder:text-slate-700 focus:border-teal-600 focus:outline-none focus:ring-2 focus:ring-teal-600/20"
        />
        {validationError && (
          <p role="alert" className="text-sm font-medium text-red-700 dark:text-red-400">
            {validationError}
          </p>
        )}
      </div>

      <div>
        <button
          type="submit"
          className="inline-flex items-center gap-2 px-6 py-3 text-sm font-semibold text-white bg-teal-600 hover:bg-teal-700 rounded-lg transition-colors focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-teal-600 whitespace-nowrap shrink-0 cursor-pointer"
        >
          <ArrowDownToLine className="w-4 h-4" aria-hidden="true" />
          <span>{t.connectBtn}</span>
        </button>
      </div>
    </form>
  );
}
