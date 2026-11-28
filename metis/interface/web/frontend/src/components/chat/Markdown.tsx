import ReactMarkdown from "react-markdown";
import remarkGfm from "remark-gfm";

/**
 * Assistant output is markdown, same as the TUI's renderAssistantMarkdown.
 * Styling stays close to the transcript: no headings larger than body text.
 */
export function Markdown({ text }: { text: string }) {
  return (
    <div className="space-y-2 text-[13px] leading-relaxed [&>*:first-child]:mt-0 [&>*:last-child]:mb-0">
      <ReactMarkdown
        remarkPlugins={[remarkGfm]}
        components={{
          p: ({ children }) => <p className="whitespace-pre-wrap">{children}</p>,
          h1: ({ children }) => <p className="font-semibold text-[var(--color-ink)]">{children}</p>,
          h2: ({ children }) => <p className="font-semibold text-[var(--color-ink)]">{children}</p>,
          h3: ({ children }) => <p className="font-semibold text-[var(--color-ink)]">{children}</p>,
          ul: ({ children }) => <ul className="list-disc space-y-1 pl-5">{children}</ul>,
          ol: ({ children }) => <ol className="list-decimal space-y-1 pl-5">{children}</ol>,
          li: ({ children }) => <li className="pl-0.5">{children}</li>,
          a: ({ href, children }) => (
            <a
              href={href}
              target="_blank"
              rel="noreferrer"
              className="text-blue-300 underline underline-offset-2"
            >
              {children}
            </a>
          ),
          blockquote: ({ children }) => (
            <blockquote className="border-l-2 border-[var(--color-line)] pl-3 text-[var(--color-muted)]">
              {children}
            </blockquote>
          ),
          pre: ({ children }) => (
            <pre className="overflow-x-auto rounded-md border border-[var(--color-line)] bg-black/30 p-3 font-mono text-[12px]">
              {children}
            </pre>
          ),
          code: ({ className, children }) => {
            const block = typeof className === "string" && className.startsWith("language-");
            if (block) return <code className={className}>{children}</code>;
            return (
              <code className="rounded bg-white/10 px-1 py-0.5 font-mono text-[12px]">
                {children}
              </code>
            );
          },
          table: ({ children }) => (
            <div className="overflow-x-auto">
              <table className="w-full border-collapse text-[12px]">{children}</table>
            </div>
          ),
          th: ({ children }) => (
            <th className="border-b border-[var(--color-line)] px-2 py-1 text-left font-medium text-[var(--color-muted)]">
              {children}
            </th>
          ),
          td: ({ children }) => (
            <td className="border-b border-[var(--color-line)]/60 px-2 py-1">{children}</td>
          ),
        }}
      >
        {text}
      </ReactMarkdown>
    </div>
  );
}
