import {Terminal} from 'lucide-react';
import {useEffect, useRef, useState} from 'react';
import type {TerminalLine} from '../types/os';

interface DiagnosticTerminalProps {
  history: TerminalLine[];
  onExecuteCommand: (command: string) => void;
}

const QUICK_COMMANDS = [
  'guardctl status',
  'guard-demo --trigger suspicious-process',
  'guardctl scan https://support-verify-account.invalid/login',
  'journalctl -u guard-agent',
  'guardctl recover',
];

export function DiagnosticTerminal({
  history,
  onExecuteCommand,
}: DiagnosticTerminalProps) {
  const [command, setCommand] = useState('');
  const endRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    endRef.current?.scrollIntoView({behavior: 'smooth'});
  }, [history]);

  function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    const trimmed = command.trim();
    if (!trimmed) return;
    onExecuteCommand(trimmed);
    setCommand('');
  }

  return (
    <div className="flex h-[calc(100vh-8.5rem)] min-h-[520px] flex-col overflow-hidden border border-zinc-800 bg-[#09090B]">
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-zinc-800 bg-[#0D0E10] px-5 py-3">
        <div className="flex items-center gap-2">
          <Terminal className="h-4 w-4 text-[#C8F904]" />
          <span className="font-mono-tabular text-xs font-bold text-zinc-100">
            DIAGNOSTIC TERMINAL · operator@guard-os
          </span>
        </div>

        <div className="flex flex-wrap items-center gap-1.5">
          {QUICK_COMMANDS.map((cmd) => (
            <button
              key={cmd}
              type="button"
              onClick={() => onExecuteCommand(cmd)}
              className="border border-zinc-700 bg-[#09090B] px-2.5 py-1 font-mono-tabular text-[11px] text-zinc-300 transition-colors hover:border-[#C8F904] hover:text-[#C8F904] whitespace-nowrap"
            >
              {cmd.split(' ').slice(0, 2).join(' ')}
            </button>
          ))}
        </div>
      </div>

      <div className="flex-1 overflow-y-auto p-5 font-mono-tabular text-xs leading-relaxed">
        <div className="space-y-1.5">
          {history.map((line) => (
            <div
              key={line.id}
              className={
                line.kind === 'command'
                  ? 'pt-1.5 font-bold text-[#C8F904]'
                  : line.kind === 'success'
                    ? 'text-emerald-400'
                    : line.kind === 'warning'
                      ? 'text-amber-300'
                      : line.kind === 'error'
                        ? 'text-red-400'
                        : 'text-zinc-300'
              }
            >
              {line.kind === 'command' ? `operator@guard:~$ ${line.text}` : line.text}
            </div>
          ))}
          <div ref={endRef} />
        </div>
      </div>

      <form
        onSubmit={handleSubmit}
        className="flex items-center gap-3 border-t border-zinc-800 bg-[#0D0E10] px-5 py-3"
      >
        <span className="font-mono-tabular text-xs font-bold text-[#C8F904] shrink-0">
          operator@guard:~$
        </span>
        <input
          type="text"
          value={command}
          onChange={(e) => setCommand(e.target.value)}
          placeholder='Type a command (try "help" or "guard-demo --trigger suspicious-process")'
          className="flex-1 bg-transparent font-mono-tabular text-xs text-zinc-100 placeholder:text-zinc-600 focus:outline-none"
        />
        <button
          type="submit"
          className="bg-[#C8F904] px-3.5 py-1.5 font-mono-tabular text-xs font-bold text-[#09090B] transition-colors hover:bg-[#d8ff38] whitespace-nowrap shrink-0"
        >
          RUN
        </button>
      </form>
    </div>
  );
}
