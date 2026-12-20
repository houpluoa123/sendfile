import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertCircle,
  Check,
  CheckCircle2,
  Copy,
  Eye,
  EyeOff,
  FileUp,
  KeyRound,
  Link2,
  Lock,
  RefreshCw,
  Type,
  Unlock,
  X,
} from 'lucide-react';
import { generateStrongPassword } from '../lib/crypto';
import {
  CHUNK_SIZE,
  formatBytes,
  formatCode12,
  type TransferKind,
  type TransferMeta,
} from '../lib/protocol';
import {
  startSenderSession,
  triggerHaptic,
  type SenderSessionHandle,
  type TransferProgress,
} from '../lib/relayClient';
import type { Translations } from '../lib/i18n';
import { QrCodeSvg } from './QrCodeSvg';
import { TransferProgressView } from './TransferProgressView';

type SendPhase = 'compose' | 'creating' | 'waiting' | 'streaming' | 'complete' | 'error';

interface SendPanelProps {
  t: Translations;
}

export function SendPanel({ t }: SendPanelProps) {
  const [kind, setKind] = useState<TransferKind>('file');
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [textPayload, setTextPayload] = useState('');
  const [usePassword, setUsePassword] = useState(false);
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [isDragging, setIsDragging] = useState(false);
  const [validationError, setValidationError] = useState<string | null>(null);

  const [phase, setPhase] = useState<SendPhase>('compose');
  const [code12, setCode12] = useState('');
  const [meta, setMeta] = useState<TransferMeta | null>(null);
  const [progress, setProgress] = useState<TransferProgress>({
    bytesTransferred: 0,
    totalBytes: 0,
    chunksDone: 0,
    totalChunks: 0,
    percent: 0,
    speedBytesPerSec: 0,
  });
  const [errorMessage, setErrorMessage] = useState('');
  const [copiedCode, setCopiedCode] = useState(false);
  const [copiedLink, setCopiedLink] = useState(false);

  const sessionRef = useRef<SenderSessionHandle | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  useEffect(() => {
    return () => {
      sessionRef.current?.cancel();
      sessionRef.current = null;
    };
  }, []);

  const textByteLength = useMemo(() => new TextEncoder().encode(textPayload).byteLength, [textPayload]);

  const shareUrl = useMemo(() => {
    if (!code12 || typeof window === 'undefined') return '';
    const url = new URL(window.location.href);
    url.search = `?code=${code12}`;
    url.hash = '';
    return url.toString();
  }, [code12]);

  const handleFilePick = (file: File | null) => {
    setValidationError(null);
    if (file) {
      setSelectedFile(file);
    }
  };

  const handleDrop = useCallback((e: React.DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    setIsDragging(false);
    const file = e.dataTransfer.files?.[0];
    if (file) {
      setKind('file');
      setSelectedFile(file);
      setValidationError(null);
    }
  }, []);

  const handleStartTransfer = async (e: React.FormEvent) => {
    e.preventDefault();
    setValidationError(null);

    if (kind === 'file' && !selectedFile) {
      setValidationError(t.emptyFileError);
      return;
    }
    if (kind === 'text' && textPayload.trim().length === 0) {
      setValidationError(t.emptyTextError);
      return;
    }
    if (usePassword && password.trim().length < 4) {
      setValidationError(t.shortPasswordError);
      return;
    }

    sessionRef.current?.cancel();
    setPhase('creating');

    try {
      const source =
        kind === 'file'
          ? { kind: 'file' as const, file: selectedFile! }
          : { kind: 'text' as const, text: textPayload };

      const handle = await startSenderSession(source, usePassword ? password : '', {
        onRegistered: (allocatedCode, registeredMeta) => {
          setCode12(allocatedCode);
          setMeta(registeredMeta);
          setProgress({
            bytesTransferred: 0,
            totalBytes: registeredMeta.size,
            chunksDone: 0,
            totalChunks: registeredMeta.totalChunks,
            percent: 0,
            speedBytesPerSec: 0,
          });
          setPhase('waiting');
          triggerHaptic(10);
        },
        onPeerJoined: () => {
          setPhase('streaming');
        },
        onProgress: (p) => {
          setPhase('streaming');
          setProgress(p);
        },
        onComplete: () => {
          setPhase('complete');
          sessionRef.current = null;
        },
        onError: (errCode, msg) => {
          sessionRef.current = null;
          const localized =
            errCode === 'SESSION_EXPIRED'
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
    } catch (err) {
      setErrorMessage(err instanceof Error ? err.message : t.wsError);
      setPhase('error');
    }
  };

  const handleCancel = () => {
    sessionRef.current?.cancel();
    sessionRef.current = null;
    setCode12('');
    setMeta(null);
    setPhase('compose');
  };

  const handleReset = () => {
    sessionRef.current?.cancel();
    sessionRef.current = null;
    setCode12('');
    setMeta(null);
    setSelectedFile(null);
    setTextPayload('');
    setPassword('');
    setUsePassword(false);
    setErrorMessage('');
    setValidationError(null);
    setPhase('compose');
  };

  const copyToClipboard = async (value: string, which: 'code' | 'link') => {
    try {
      await navigator.clipboard.writeText(value);
      triggerHaptic(10);
      if (which === 'code') {
        setCopiedCode(true);
        setTimeout(() => setCopiedCode(false), 1800);
      } else {
        setCopiedLink(true);
        setTimeout(() => setCopiedLink(false), 1800);
      }
    } catch {
      // Fallback ignored if clipboard blocked
    }
  };

  if (phase === 'waiting' && meta) {
    const formattedCode = formatCode12(code12);
    return (
      <div className="space-y-6">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div>
            <h2 className="text-xl font-semibold text-slate-900 dark:text-slate-50 tracking-tight">
              {t.waitingTitle}
            </h2>
            <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">{t.waitingSubtitle}</p>
          </div>
          <div className="flex items-center gap-2 text-xs font-medium text-slate-600 dark:text-slate-300">
            {usePassword ? (
              <>
                <Lock className="w-3.5 h-3.5 text-teal-600 dark:text-teal-400" aria-hidden="true" />
                <span>{t.encryptedLabel}</span>
              </>
            ) : (
              <>
                <Unlock className="w-3.5 h-3.5 text-slate-400" aria-hidden="true" />
                <span>{t.plainLabel}</span>
              </>
            )}
          </div>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-[1fr_auto] gap-8 items-center border-y border-slate-200 dark:border-slate-800 py-6">
          <div className="space-y-5">
            <div>
              <div className="text-xs font-medium text-slate-500 dark:text-slate-400">
                {t.codeLabel}
              </div>
              <div
                data-testid="generated-code"
                className="mt-1.5 text-3xl sm:text-4xl font-semibold tracking-wider text-slate-900 dark:text-white font-mono tabular-nums select-all"
              >
                {formattedCode}
              </div>
            </div>

            {/* Clean unboxed file metadata with typographic separators */}
            <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1 text-xs text-slate-500 dark:text-slate-400 font-mono tabular-nums">
              <span className="font-sans font-medium text-slate-700 dark:text-slate-300 truncate max-w-[220px]">
                {meta.name}
              </span>
              <span aria-hidden="true">·</span>
              <span>{formatBytes(meta.size)}</span>
              <span aria-hidden="true">·</span>
              <span>
                {meta.totalChunks} × {Math.round(CHUNK_SIZE / 1024)} KB
              </span>
            </div>

            <div className="flex flex-wrap items-center gap-3 pt-1">
              <button
                type="button"
                onClick={() => copyToClipboard(code12, 'code')}
                className="inline-flex items-center gap-2 px-4 py-2.5 text-sm font-medium text-white bg-teal-600 hover:bg-teal-700 dark:bg-teal-600 dark:hover:bg-teal-500 rounded-lg transition-colors focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-teal-600 whitespace-nowrap shrink-0 cursor-pointer"
              >
                {copiedCode ? (
                  <Check className="w-4 h-4" aria-hidden="true" />
                ) : (
                  <Copy className="w-4 h-4" aria-hidden="true" />
                )}
                <span>{copiedCode ? t.copied : t.copyCode}</span>
              </button>

              <button
                type="button"
                onClick={() => copyToClipboard(shareUrl, 'link')}
                className="inline-flex items-center gap-2 px-4 py-2.5 text-sm font-medium text-slate-800 dark:text-slate-100 bg-slate-100 hover:bg-slate-200 dark:bg-slate-800 dark:hover:bg-slate-700 rounded-lg transition-colors focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-teal-600 whitespace-nowrap shrink-0 cursor-pointer"
              >
                {copiedLink ? (
                  <Check className="w-4 h-4 text-teal-600 dark:text-teal-400" aria-hidden="true" />
                ) : (
                  <Link2 className="w-4 h-4" aria-hidden="true" />
                )}
                <span>{copiedLink ? t.linkCopied : t.copyLink}</span>
              </button>
            </div>
          </div>

          <div className="flex flex-col items-center gap-2.5">
            <QrCodeSvg value={shareUrl} size={184} label={`${t.qrHint}: ${formattedCode}`} />
            <p className="text-xs text-slate-500 dark:text-slate-400 text-center max-w-[200px] text-balance">
              {t.qrHint}
            </p>
          </div>
        </div>

        <div className="flex justify-end">
          <button
            type="button"
            onClick={handleCancel}
            className="inline-flex items-center gap-1.5 px-4 py-2 text-sm font-medium text-slate-700 dark:text-slate-300 border border-slate-300 dark:border-slate-700 rounded-lg hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-teal-600 whitespace-nowrap shrink-0 cursor-pointer"
          >
            <X className="w-4 h-4" aria-hidden="true" />
            <span>{t.cancelTransfer}</span>
          </button>
        </div>
      </div>
    );
  }

  if (phase === 'streaming' && meta) {
    return (
      <TransferProgressView
        title={t.streamingSend}
        meta={meta}
        hasPassword={usePassword}
        progress={progress}
        t={t}
        onCancel={handleCancel}
      />
    );
  }

  if (phase === 'complete') {
    return (
      <div className="py-4 space-y-5">
        <div className="flex items-start gap-3.5">
          <CheckCircle2
            className="w-6 h-6 text-emerald-600 dark:text-emerald-400 shrink-0 mt-0.5"
            aria-hidden="true"
          />
          <div className="space-y-1">
            <h2 className="text-xl font-semibold text-slate-900 dark:text-slate-50">
              {t.completeSendTitle}
            </h2>
            <p className="text-sm text-slate-600 dark:text-slate-400 max-w-xl">
              {t.completeSendSub}
            </p>
          </div>
        </div>

        {meta && (
          <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1 text-xs text-slate-500 dark:text-slate-400 font-mono tabular-nums pt-2 border-t border-slate-200 dark:border-slate-800">
            <span className="font-sans font-medium text-slate-700 dark:text-slate-300">
              {meta.name}
            </span>
            <span aria-hidden="true">·</span>
            <span>{formatBytes(meta.size)}</span>
            <span aria-hidden="true">·</span>
            <span className="font-sans text-emerald-700 dark:text-emerald-400">
              {t.sessionDestroyed}
            </span>
          </div>
        )}

        <div>
          <button
            type="button"
            onClick={handleReset}
            className="inline-flex items-center gap-2 px-5 py-2.5 text-sm font-medium text-white bg-teal-600 hover:bg-teal-700 rounded-lg transition-colors focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-teal-600 whitespace-nowrap shrink-0 cursor-pointer"
          >
            <RefreshCw className="w-4 h-4" aria-hidden="true" />
            <span>{t.newTransfer}</span>
          </button>
        </div>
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
              setPhase('compose');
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
    <form onSubmit={handleStartTransfer} className="space-y-6" noValidate>
      {/* Payload Kind Selector */}
      <div
        role="tablist"
        aria-label="Payload type"
        className="inline-flex items-center gap-1 p-1 rounded-lg bg-slate-100 dark:bg-slate-800/80"
      >
        <button
          type="button"
          role="tab"
          aria-selected={kind === 'file'}
          onClick={() => {
            setKind('file');
            setValidationError(null);
          }}
          className={`inline-flex items-center gap-2 px-3.5 py-2 text-sm font-medium rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
            kind === 'file'
              ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-white shadow-xs'
              : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
          }`}
        >
          <FileUp className="w-4 h-4" aria-hidden="true" />
          <span>{t.modeFile}</span>
        </button>

        <button
          type="button"
          role="tab"
          aria-selected={kind === 'text'}
          onClick={() => {
            setKind('text');
            setValidationError(null);
          }}
          className={`inline-flex items-center gap-2 px-3.5 py-2 text-sm font-medium rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
            kind === 'text'
              ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-white shadow-xs'
              : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
          }`}
        >
          <Type className="w-4 h-4" aria-hidden="true" />
          <span>{t.modeText}</span>
        </button>
      </div>

      {/* File Dropzone or Textarea */}
      {kind === 'file' ? (
        <div
          onDragOver={(e) => {
            e.preventDefault();
            setIsDragging(true);
          }}
          onDragLeave={() => setIsDragging(false)}
          onDrop={handleDrop}
          className={`rounded-xl border border-dashed p-6 sm:p-8 transition-colors ${
            isDragging
              ? 'border-teal-600 bg-teal-50/50 dark:bg-teal-950/20'
              : 'border-slate-300 dark:border-slate-700 bg-slate-50/70 dark:bg-slate-900/40'
          }`}
        >
          <input
            ref={fileInputRef}
            id="sendfile-file-input"
            type="file"
            aria-hidden="true"
            tabIndex={-1}
            className="sr-only"
            onChange={(e) => handleFilePick(e.target.files?.[0] ?? null)}
          />

          {selectedFile ? (
            <div className="flex flex-wrap items-center justify-between gap-4">
              <div className="min-w-0 space-y-1">
                <div className="text-base font-semibold text-slate-900 dark:text-slate-50 truncate max-w-md">
                  {selectedFile.name}
                </div>
                <div className="flex items-center gap-2 text-xs text-slate-500 dark:text-slate-400 font-mono tabular-nums">
                  <span>{formatBytes(selectedFile.size)}</span>
                  <span aria-hidden="true">·</span>
                  <span>{selectedFile.type || 'application/octet-stream'}</span>
                  <span aria-hidden="true">·</span>
                  <span>{Math.max(1, Math.ceil(selectedFile.size / CHUNK_SIZE))} chunks</span>
                </div>
              </div>
              <button
                type="button"
                onClick={() => fileInputRef.current?.click()}
                className="px-3.5 py-2 text-sm font-medium text-slate-700 dark:text-slate-200 border border-slate-300 dark:border-slate-700 rounded-lg hover:bg-white dark:hover:bg-slate-800 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
              >
                {t.changeFile}
              </button>
            </div>
          ) : (
            <div className="flex flex-col sm:flex-row items-start sm:items-center justify-between gap-4">
              <div className="space-y-1">
                <div className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                  {t.dropzoneTitle}
                </div>
                <p className="text-xs text-slate-500 dark:text-slate-400">{t.dropzoneHint}</p>
              </div>
              <button
                type="button"
                onClick={() => fileInputRef.current?.click()}
                className="inline-flex items-center gap-2 px-4 py-2.5 text-sm font-medium text-slate-900 dark:text-slate-100 bg-white dark:bg-slate-800 border border-slate-300 dark:border-slate-700 rounded-lg hover:bg-slate-50 dark:hover:bg-slate-700 transition-colors focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-teal-600 whitespace-nowrap shrink-0 cursor-pointer"
              >
                <FileUp className="w-4 h-4" aria-hidden="true" />
                <span>{t.chooseFile}</span>
              </button>
            </div>
          )}
        </div>
      ) : (
        <div className="space-y-2">
          <div className="flex items-center justify-between gap-2">
            <label
              htmlFor="sendfile-text-input"
              className="text-sm font-medium text-slate-800 dark:text-slate-200"
            >
              {t.textLabel}
            </label>
            <span className="text-xs text-slate-500 dark:text-slate-400 font-mono tabular-nums">
              {t.textSizeLabel}: {formatBytes(textByteLength)}
            </span>
          </div>
          <textarea
            id="sendfile-text-input"
            rows={5}
            value={textPayload}
            onChange={(e) => {
              setTextPayload(e.target.value);
              setValidationError(null);
            }}
            placeholder={t.textPlaceholder}
            className="w-full rounded-xl border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900/60 px-4 py-3 text-sm text-slate-900 dark:text-slate-100 placeholder:text-slate-400 dark:placeholder:text-slate-500 font-mono focus:border-teal-600 focus:outline-none focus:ring-2 focus:ring-teal-600/20 resize-y"
          />
        </div>
      )}

      {/* Optional Client-Side E2EE Password */}
      <div className="pt-2 border-t border-slate-200 dark:border-slate-800 space-y-3">
        <label className="flex items-start gap-3 cursor-pointer select-none">
          <input
            type="checkbox"
            checked={usePassword}
            onChange={(e) => {
              setUsePassword(e.target.checked);
              setValidationError(null);
            }}
            className="mt-0.5 h-4 w-4 rounded border-slate-300 dark:border-slate-600 text-teal-600 focus:ring-teal-600 cursor-pointer"
          />
          <span className="space-y-0.5">
            <span className="block text-sm font-medium text-slate-900 dark:text-slate-100">
              {t.passwordToggle}
            </span>
            <span className="block text-xs text-slate-500 dark:text-slate-400">
              {t.passwordHint}
            </span>
          </span>
        </label>

        {usePassword && (
          <div className="relative max-w-md pl-7">
            <label htmlFor="sendfile-password" className="sr-only">
              {t.passwordPlaceholder}
            </label>
            <input
              id="sendfile-password"
              type={showPassword ? 'text' : 'password'}
              value={password}
              onChange={(e) => {
                setPassword(e.target.value);
                setValidationError(null);
              }}
              placeholder={t.passwordPlaceholder}
              autoComplete="new-password"
              className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3.5 py-2.5 pr-20 text-sm text-slate-900 dark:text-slate-100 placeholder:text-slate-400 focus:border-teal-600 focus:outline-none focus:ring-2 focus:ring-teal-600/20"
            />
            <div className="absolute right-2 top-1/2 -translate-y-1/2 flex items-center gap-0.5">
              <button
                type="button"
                onClick={() => {
                  setPassword(generateStrongPassword(16));
                  setShowPassword(true);
                  setValidationError(null);
                  triggerHaptic(8);
                }}
                aria-label={t.generatePassword}
                title={t.generatePassword}
                className="p-1.5 text-slate-500 hover:text-teal-500 dark:text-slate-400 dark:hover:text-teal-400 cursor-pointer"
              >
                <KeyRound className="w-4 h-4" aria-hidden="true" />
              </button>
              <button
                type="button"
                onClick={() => setShowPassword((prev) => !prev)}
                aria-label={showPassword ? 'Hide password' : 'Show password'}
                className="p-1.5 text-slate-500 hover:text-slate-800 dark:text-slate-400 dark:hover:text-slate-200 cursor-pointer"
              >
                {showPassword ? (
                  <EyeOff className="w-4 h-4" aria-hidden="true" />
                ) : (
                  <Eye className="w-4 h-4" aria-hidden="true" />
                )}
              </button>
            </div>
          </div>
        )}
      </div>

      {validationError && (
        <div
          role="alert"
          className="flex items-center gap-2 text-sm text-red-700 dark:text-red-400 font-medium"
        >
          <AlertCircle className="w-4 h-4 shrink-0" aria-hidden="true" />
          <span>{validationError}</span>
        </div>
      )}

      <div className="flex items-center justify-end pt-1">
        <button
          type="submit"
          disabled={phase === 'creating'}
          className="inline-flex items-center justify-center gap-2 px-6 py-3 text-sm font-semibold text-white bg-teal-600 hover:bg-teal-700 disabled:opacity-60 rounded-lg transition-colors focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-teal-600 whitespace-nowrap shrink-0 cursor-pointer"
        >
          {phase === 'creating' ? t.creatingSession : t.createTransfer}
        </button>
      </div>
    </form>
  );
}
