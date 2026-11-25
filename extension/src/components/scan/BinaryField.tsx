import { useEffect, useRef } from "react";

/**
 * Subtle floating binary (0/1) particle field drawn on a canvas.
 * Respects prefers-reduced-motion (renders one static frame).
 */
export function BinaryField({ className }: { className?: string }) {
  const ref = useRef<HTMLCanvasElement>(null);

  useEffect(() => {
    const canvas = ref.current;
    if (!canvas) return;
    const ctx = canvas.getContext("2d");
    if (!ctx) return;

    const reduced = window.matchMedia(
      "(prefers-reduced-motion: reduce)",
    ).matches;
    const fontSize = 14;
    let cols = 0;
    let drops: number[] = [];
    let raf = 0;

    const resize = () => {
      const dpr = Math.min(window.devicePixelRatio || 1, 2);
      canvas.width = canvas.offsetWidth * dpr;
      canvas.height = canvas.offsetHeight * dpr;
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      cols = Math.max(1, Math.ceil(canvas.offsetWidth / fontSize));
      drops = Array.from(
        { length: cols },
        () => Math.floor(Math.random() * -80),
      );
    };

    const drawColumn = (x: number, y: number) => {
      ctx.font = `${fontSize}px "JetBrains Mono", ui-monospace, monospace`;
      const char = Math.random() > 0.5 ? "1" : "0";
      ctx.fillStyle =
        Math.random() > 0.93
          ? "rgba(0,229,255,0.75)"
          : "rgba(127,242,255,0.28)";
      ctx.fillText(char, x, y);
    };

    const frame = () => {
      ctx.clearRect(0, 0, canvas.offsetWidth, canvas.offsetHeight);
      for (let i = 0; i < cols; i++) {
        const x = i * fontSize + 4;
        const y = drops[i] * fontSize;
        drawColumn(x, y);
        if (y > canvas.offsetHeight && Math.random() > 0.976) drops[i] = 0;
        drops[i] += 1;
      }
    };

    resize();
    if (reduced) {
      frame();
      return;
    }
    const loop = () => {
      frame();
      raf = requestAnimationFrame(loop);
    };
    raf = requestAnimationFrame(loop);
    window.addEventListener("resize", resize);
    return () => {
      cancelAnimationFrame(raf);
      window.removeEventListener("resize", resize);
    };
  }, []);

  return (
    <canvas
      ref={ref}
      aria-hidden="true"
      className={className}
    />
  );
}
