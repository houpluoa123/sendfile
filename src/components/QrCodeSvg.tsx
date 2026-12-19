import { useMemo } from 'react';
import { generateQrMatrix, generateQrSvgPath } from '../lib/qrcode';

interface QrCodeSvgProps {
  value: string;
  size?: number;
  label?: string;
}

export function QrCodeSvg({ value, size = 188, label = 'Transfer QR Code' }: QrCodeSvgProps) {
  const { viewBoxSize, pathD } = useMemo(() => {
    const matrix = generateQrMatrix(value);
    return generateQrSvgPath(matrix, 4);
  }, [value]);

  return (
    <div
      className="inline-flex items-center justify-center rounded-xl bg-white p-2 border border-slate-200 dark:border-slate-700"
      style={{ width: size, height: size }}
    >
      <svg
        role="img"
        aria-label={label}
        viewBox={`0 0 ${viewBoxSize} ${viewBoxSize}`}
        className="w-full h-full block"
        shapeRendering="crispEdges"
      >
        <rect width={viewBoxSize} height={viewBoxSize} fill="#FFFFFF" />
        <path d={pathD} fill="#0F172A" />
      </svg>
    </div>
  );
}
