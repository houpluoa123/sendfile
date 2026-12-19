import { Lock, Unlock } from 'lucide-react';
import { formatBytes, formatSpeed, type TransferMeta } from '../lib/protocol';
import type { TransferProgress } from '../lib/relayClient';
import type { Translations } from '../lib/i18n';

interface TransferProgressViewProps {
  title: string;
  meta: TransferMeta;
  hasPassword: boolean;
  progress: TransferProgress;
  t: Translations;
  onCancel: () => void;
}

export function TransferProgressView({
  title,
  meta,
  hasPassword,
  progress,
  t,
  onCancel,
}: TransferProgressViewProps) {
  const pct = Math.min(100, Math.max(0, Math.round(progress.percent)));

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div className="min-w-0">
          <h2 className="text-xl font-semibold text-slate-900 dark:text-slate-50 tracking-tight">
            {title}
          </h2>
          <p className="mt-1 text-sm text-slate-600 dark:text-slate-400 truncate max-w-md">
            {meta.name}
          </p>
        </div>
        <div className="flex items-center gap-2 text-xs font-medium text-slate-600 dark:text-slate-300 shrink-0">
          {hasPassword ? (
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

      {/* Progress Bar */}
      <div className="space-y-2">
        <div
          role="progressbar"
          aria-label={t.progressLabel}
          aria-valuenow={pct}
          aria-valuemin={0}
          aria-valuemax={100}
          className="h-2.5 w-full rounded-full bg-slate-200 dark:bg-slate-800 overflow-hidden"
        >
          <div
            className="h-full bg-teal-600 dark:bg-teal-500 transition-transform duration-150 ease-out origin-left"
            style={{ transform: `scaleX(${pct / 100})` }}
          />
        </div>
        <div className="flex items-center justify-between text-xs text-slate-500 dark:text-slate-400 font-mono tabular-nums">
          <span>
            {formatBytes(progress.bytesTransferred)} / {formatBytes(progress.totalBytes)}
          </span>
          <span className="font-semibold text-slate-900 dark:text-slate-100">{pct}%</span>
        </div>
      </div>

      {/* Structured 3-column metrics with hairline dividers (no nested cards) */}
      <div className="grid grid-cols-1 sm:grid-cols-3 divide-y sm:divide-y-0 sm:divide-x divide-slate-200 dark:divide-slate-800 border-y border-slate-200 dark:border-slate-800 py-4">
        <div className="pb-3 sm:pb-0 sm:pr-5">
          <div className="text-xs text-slate-500 dark:text-slate-400">{t.speedLabel}</div>
          <div className="mt-1 text-lg font-semibold text-slate-900 dark:text-slate-50 font-mono tabular-nums">
            {formatSpeed(progress.speedBytesPerSec)}
          </div>
        </div>
        <div className="py-3 sm:py-0 sm:px-5">
          <div className="text-xs text-slate-500 dark:text-slate-400">{t.transferredLabel}</div>
          <div className="mt-1 text-lg font-semibold text-slate-900 dark:text-slate-50 font-mono tabular-nums">
            {formatBytes(progress.bytesTransferred)}
          </div>
        </div>
        <div className="pt-3 sm:pt-0 sm:pl-5">
          <div className="text-xs text-slate-500 dark:text-slate-400">{t.chunksLabel}</div>
          <div className="mt-1 text-lg font-semibold text-slate-900 dark:text-slate-50 font-mono tabular-nums">
            {progress.chunksDone} / {progress.totalChunks}
          </div>
        </div>
      </div>

      <div className="flex justify-end">
        <button
          type="button"
          onClick={onCancel}
          className="px-4 py-2 text-sm font-medium text-slate-700 dark:text-slate-300 border border-slate-300 dark:border-slate-700 rounded-lg hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-teal-600 whitespace-nowrap shrink-0 cursor-pointer"
        >
          {t.cancelTransfer}
        </button>
      </div>
    </div>
  );
}
