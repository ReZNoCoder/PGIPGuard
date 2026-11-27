"""RAM/CPU sampling for the PasarGuard IP Guard Telegram bot (stdlib only)."""
from __future__ import annotations

import os
import sys
import time
from collections import deque
from dataclasses import dataclass
from typing import Callable

try:
    import resource as _rusage
except ImportError:
    _rusage = None

TOTAL_RAM_MB: float | None = None


def process_cpu_seconds() -> float:
    """CPU seconds (user+system) consumed by this process since start."""
    if _rusage is not None:
        usage = _rusage.getrusage(_rusage.RUSAGE_SELF)
        return float(usage.ru_utime) + float(usage.ru_stime)
    return float(time.process_time())


def _proc_status_kb(field: str) -> float | None:
    try:
        with open('/proc/self/status', encoding='utf-8') as handle:
            for line in handle:
                if line.startswith(field + ':'):
                    parts = line.split()
                    return float(parts[1])
    except (OSError, ValueError, IndexError):
        return None
    return None


def _windows_memory_mb() -> tuple[float | None, float | None]:
    if sys.platform != 'win32':
        return (None, None)
    try:
        import ctypes
        from ctypes import wintypes

        class ProcessMemoryCounters(ctypes.Structure):
            _fields_ = [
                ('cb', wintypes.DWORD),
                ('PageFaultCount', wintypes.DWORD),
                ('PeakWorkingSetSize', ctypes.c_size_t),
                ('WorkingSetSize', ctypes.c_size_t),
                ('QuotaPeakPagedPoolUsage', ctypes.c_size_t),
                ('QuotaPagedPoolUsage', ctypes.c_size_t),
                ('QuotaPeakNonPagedPoolUsage', ctypes.c_size_t),
                ('QuotaNonPagedPoolUsage', ctypes.c_size_t),
                ('PagefileUsage', ctypes.c_size_t),
                ('PeakPagefileUsage', ctypes.c_size_t),
            ]

        counters = ProcessMemoryCounters()
        counters.cb = ctypes.sizeof(counters)
        process = ctypes.windll.kernel32.GetCurrentProcess()
        get_info = ctypes.windll.psapi.GetProcessMemoryInfo
        get_info.argtypes = [wintypes.HANDLE, ctypes.POINTER(ProcessMemoryCounters), wintypes.DWORD]
        get_info.restype = wintypes.BOOL
        if not get_info(process, ctypes.byref(counters), counters.cb):
            return (None, None)
        unit = 1024.0 * 1024.0
        return (float(counters.WorkingSetSize) / unit, float(counters.PeakWorkingSetSize) / unit)
    except Exception:
        return (None, None)


def current_ram_mb() -> float | None:
    kb = _proc_status_kb('VmRSS')
    if kb is not None:
        return kb / 1024.0
    working_set, _ = _windows_memory_mb()
    return working_set


def peak_ram_mb() -> float | None:
    kb = _proc_status_kb('VmHWM')
    if kb is not None:
        return kb / 1024.0
    _, peak = _windows_memory_mb()
    if peak is not None:
        return peak
    if _rusage is None:
        return None
    value = float(_rusage.getrusage(_rusage.RUSAGE_SELF).ru_maxrss)
    return value / (1024.0 * 1024.0) if sys.platform == 'darwin' else value / 1024.0


def system_ram_mb() -> float | None:
    global TOTAL_RAM_MB
    if TOTAL_RAM_MB is not None:
        return TOTAL_RAM_MB
    value: float | None = None
    try:
        pages = os.sysconf('SC_PHYS_PAGES')
        page_size = os.sysconf('SC_PAGE_SIZE')
        if pages and page_size:
            value = float(pages) * float(page_size) / (1024.0 * 1024.0)
    except (ValueError, OSError, AttributeError, TypeError):
        value = None
    if value is None and sys.platform == 'win32':
        value = _windows_system_ram_mb()
    TOTAL_RAM_MB = value
    return value


def _windows_system_ram_mb() -> float | None:
    try:
        import ctypes

        class MemoryStatusEx(ctypes.Structure):
            _fields_ = [
                ('dwLength', ctypes.c_ulong),
                ('dwMemoryLoad', ctypes.c_ulong),
                ('ullTotalPhys', ctypes.c_ulonglong),
                ('ullAvailPhys', ctypes.c_ulonglong),
                ('ullTotalPageFile', ctypes.c_ulonglong),
                ('ullAvailPageFile', ctypes.c_ulonglong),
                ('ullTotalVirtual', ctypes.c_ulonglong),
                ('ullAvailVirtual', ctypes.c_ulonglong),
                ('ullAvailExtendedVirtual', ctypes.c_ulonglong),
            ]

        status = MemoryStatusEx()
        status.dwLength = ctypes.sizeof(status)
        if not ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(status)):
            return None
        return float(status.ullTotalPhys) / (1024.0 * 1024.0)
    except Exception:
        return None


def percent_of(value: float | None, total: float | None) -> float | None:
    if not value or not total:
        return None
    return value / total * 100.0


def ram_text(ram_mb: float | None, percent: float | None = None) -> str:
    if ram_mb is None:
        return 'نامشخص'
    text = f'{ram_mb:.1f}MB'
    if percent is not None:
        text += f' ({percent:.1f}%)'
    return text


def uptime_text(seconds: float) -> str:
    total = int(max(seconds, 0))
    days, rem = divmod(total, 86400)
    hours, rem = divmod(rem, 3600)
    minutes, secs = divmod(rem, 60)
    parts = []
    if days:
        parts.append(f'{days}d')
    if days or hours:
        parts.append(f'{hours}h')
    parts.append(f'{minutes}m')
    parts.append(f'{secs}s')
    return ' '.join(parts)


@dataclass
class Sample:
    duration: float = 0.0
    cpu_seconds: float = 0.0
    cpu_percent: float = 0.0
    ram_mb: float | None = None
    ram_peak_mb: float | None = None
    ram_percent: float | None = None
    finished_at: float = 0.0


class ResourceTracker:
    """Measures one activity and keeps a rolling average of finished ones."""

    def __init__(self, history: int = 60, *, cpu_seconds: Callable[[], float] = process_cpu_seconds,
                 ram_mb: Callable[[], float | None] = current_ram_mb,
                 peak_mb: Callable[[], float | None] = peak_ram_mb,
                 total_mb: Callable[[], float | None] = system_ram_mb):
        self.history: deque[Sample] = deque(maxlen=max(1, history))
        self._cpu = cpu_seconds
        self._ram = ram_mb
        self._peak = peak_mb
        self._total = total_mb
        self.created_at = time.time()

    def start(self) -> tuple[float, float, float | None]:
        return (time.monotonic(), self._cpu(), self._ram())

    def finish(self, mark: tuple[float, float, float | None], *, now: float | None = None) -> Sample:
        started, cpu_before, ram_before = mark
        moment = time.monotonic() if now is None else now
        duration = max(moment - started, 0.0)
        cpu_used = max(self._cpu() - cpu_before, 0.0)
        ram = self._ram()
        if ram is None:
            ram = ram_before
        peak = self._peak()
        if ram is not None and (peak is None or ram > peak):
            peak = ram
        total = self._total()
        sample = Sample(
            duration=duration,
            cpu_seconds=cpu_used,
            cpu_percent=(cpu_used / duration * 100.0) if duration > 0 else 0.0,
            ram_mb=ram,
            ram_peak_mb=peak,
            ram_percent=percent_of(ram, total),
            finished_at=time.time(),
        )
        self.history.append(sample)
        return sample

    def last(self) -> Sample | None:
        return self.history[-1] if self.history else None

    def average(self) -> Sample | None:
        if not self.history:
            return None
        count = len(self.history)
        rams = [s.ram_mb for s in self.history if s.ram_mb is not None]
        peaks = [s.ram_peak_mb for s in self.history if s.ram_peak_mb is not None]
        ram_mb = sum(rams) / len(rams) if rams else None
        total = self._total()
        return Sample(
            duration=sum(s.duration for s in self.history) / count,
            cpu_seconds=sum(s.cpu_seconds for s in self.history) / count,
            cpu_percent=sum(s.cpu_percent for s in self.history) / count,
            ram_mb=ram_mb,
            ram_peak_mb=(sum(peaks) / len(peaks)) if peaks else None,
            ram_percent=percent_of(ram_mb, total) if ram_mb is not None else None,
        )

    def activity_text(self, sample: Sample | None) -> str:
        if sample is None:
            return '💻 مصرف منابع: هنوز بررسی ثبت نشده است.'
        peak = f' | بیشینه {ram_text(sample.ram_peak_mb)}' if sample.ram_peak_mb else ''
        lines = [
            f'💻 منابع این بررسی: {sample.duration:.1f}s | '
            f'CPU {sample.cpu_percent:.1f}% ({sample.cpu_seconds:.2f}s) | '
            f'RAM {ram_text(sample.ram_mb, sample.ram_percent)}{peak}'
        ]
        average = self.average()
        if average is not None:
            lines.append(f'📊 میانگین {len(self.history)} بررسی اخیر: CPU {average.cpu_percent:.1f}% | RAM {ram_text(average.ram_mb, average.ram_percent)}')
        return '\n'.join(lines)

    def summary(self) -> str:
        current = self._ram()
        total = self._total()
        ram = ram_text(current, percent_of(current, total))
        average = self.average()
        if average is None:
            return f'💻 منابع: RAM {ram} | هنوز بررسی ثبت نشده'
        return (f'💻 منابع: RAM {ram} | میانگین CPU '
                f'{average.cpu_percent:.1f}% و RAM {ram_text(average.ram_mb, average.ram_percent)} '
                f'در {len(self.history)} بررسی اخیر')

    def report(self) -> str:
        total = self._total()
        current = self._ram()
        peak = self._peak()
        lines = ['💻 مصرف منابع بات', '']
        if total:
            lines.append(f'RAM فعلی: {ram_text(current, percent_of(current, total))} از {total:.1f}MB')
        else:
            lines.append(f'RAM فعلی: {ram_text(current)}')
        lines.append(f'بیشینه RAM از زمان روشن شدن: {ram_text(peak)}')
        lines.append(f'مدت روشن بودن: {uptime_text(time.time() - self.created_at)}')
        last = self.last()
        if last is not None:
            lines.append('')
            lines.append('آخرین بررسی:')
            lines.append(f'مدت {last.duration:.1f}s | CPU {last.cpu_percent:.1f}% ({last.cpu_seconds:.2f}s) | RAM {ram_text(last.ram_mb, last.ram_percent)}')
        else:
            lines.append('')
            lines.append('هنوز بررسی‌ای ثبت نشده است.')
        average = self.average()
        if average is not None:
            lines.append('')
            lines.append(f'میانگین {len(self.history)} بررسی اخیر:')
            lines.append(f'مدت {average.duration:.1f}s | CPU {average.cpu_percent:.1f}% | RAM {ram_text(average.ram_mb, average.ram_percent)}')
        return '\n'.join(lines)