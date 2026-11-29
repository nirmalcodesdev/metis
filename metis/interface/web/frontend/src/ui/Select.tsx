import { useEffect, useId, useRef, useState } from "react";
import { Check, ChevronDown } from "lucide-react";

export interface SelectOption {
  value: string;
  label: string;
  hint?: string;
}

/**
 * A select we own.
 *
 * A native <select> cannot be styled into something that belongs in this
 * console, so this is a listbox: the trigger keeps focus, the list takes
 * `aria-activedescendant`, arrows/Home/End move, letters jump, Enter commits,
 * Escape and Tab close and hand focus back.
 */
export function Select({
  value,
  options,
  onChange,
  placeholder = "Select…",
  disabled = false,
  label,
  className,
}: {
  value: string;
  options: SelectOption[];
  onChange: (value: string) => void;
  placeholder?: string;
  disabled?: boolean;
  label?: string;
  className?: string;
}) {
  const [open, setOpen] = useState(false);
  const [active, setActive] = useState(0);
  const root = useRef<HTMLDivElement>(null);
  const trigger = useRef<HTMLButtonElement>(null);
  const listbox = useRef<HTMLDivElement>(null);
  const id = useId();
  const selectedIndex = options.findIndex((option) => option.value === value);
  const current = selectedIndex >= 0 ? options[selectedIndex] : null;

  const close = (refocus = true) => {
    setOpen(false);
    if (refocus) trigger.current?.focus();
  };

  const choose = (index: number) => {
    const option = options[index];
    if (!option) return;
    onChange(option.value);
    close();
  };

  useEffect(() => {
    if (!open) return;
    setActive(selectedIndex >= 0 ? selectedIndex : 0);
    listbox.current?.focus();
    const onPointer = (event: PointerEvent) => {
      if (!root.current?.contains(event.target as Node)) setOpen(false);
    };
    document.addEventListener("pointerdown", onPointer);
    return () => document.removeEventListener("pointerdown", onPointer);
    // eslint-disable-next-line react-hooks/exhaustive-deps -- open is the only trigger
  }, [open]);

  const onKeyDown = (event: React.KeyboardEvent) => {
    if (event.key === "ArrowDown" || event.key === "ArrowUp") {
      event.preventDefault();
      const delta = event.key === "ArrowDown" ? 1 : -1;
      setActive((index) => Math.min(options.length - 1, Math.max(0, index + delta)));
      return;
    }
    if (event.key === "Home") {
      event.preventDefault();
      setActive(0);
      return;
    }
    if (event.key === "End") {
      event.preventDefault();
      setActive(options.length - 1);
      return;
    }
    if (event.key === "Enter" || event.key === " ") {
      event.preventDefault();
      choose(active);
      return;
    }
    if (event.key === "Escape") {
      event.preventDefault();
      close();
      return;
    }
    if (event.key === "Tab") {
      close(false);
      return;
    }
    // Typeahead: jump to the next option that starts with the pressed key.
    if (/^[a-z0-9]$/i.test(event.key)) {
      const lower = event.key.toLowerCase();
      for (let offset = 1; offset <= options.length; offset += 1) {
        const index = (active + offset) % options.length;
        if (options[index]?.label.toLowerCase().startsWith(lower)) {
          setActive(index);
          break;
        }
      }
    }
  };

  return (
    <div ref={root} className={`relative ${className ?? ""}`}>
      <button
        ref={trigger}
        type="button"
        aria-haspopup="listbox"
        aria-expanded={open}
        aria-label={label}
        disabled={disabled}
        onClick={() => (open ? close() : setOpen(true))}
        onKeyDown={(event) => {
          if (event.key === "ArrowDown" || event.key === "Enter") {
            event.preventDefault();
            setOpen(true);
          }
        }}
        className="field flex items-center justify-between gap-2 text-left"
      >
        <span className={`min-w-0 truncate ${current ? "" : "text-[var(--color-faint)]"}`}>
          {current?.label ?? placeholder}
        </span>
        <ChevronDown
          size={13}
          aria-hidden
          className={`shrink-0 text-[var(--color-faint)] transition-transform duration-150 ${
            open ? "rotate-180" : ""
          }`}
        />
      </button>

      {open && (
        <div
          ref={listbox}
          role="listbox"
          tabIndex={-1}
          aria-activedescendant={`${id}-${active}`}
          aria-label={label}
          onKeyDown={onKeyDown}
          className="menu"
        >
          {options.length === 0 && (
            <p className="px-2 py-2 text-[12px] text-[var(--color-faint)]">Nothing to choose</p>
          )}
          {options.map((option, index) => (
            <button
              key={`${option.value}-${index}`}
              id={`${id}-${index}`}
              type="button"
              role="option"
              aria-selected={index === selectedIndex}
              data-active={index === active}
              onPointerEnter={() => setActive(index)}
              onClick={() => choose(index)}
              className="menu-item"
            >
              <span className="min-w-0 flex-1 truncate">{option.label}</span>
              {option.hint && (
                <span className="shrink-0 text-[11px] text-[var(--color-faint)]">{option.hint}</span>
              )}
              {index === selectedIndex && (
                <Check size={12} aria-hidden className="shrink-0 text-[var(--color-accent)]" />
              )}
            </button>
          ))}
        </div>
      )}
    </div>
  );
}
