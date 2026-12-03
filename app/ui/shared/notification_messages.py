"""Shared notification messages and OS sound."""
import os
from pathlib import Path

ANALYSIS_MESSAGES = {
    'OK': ('info', 'Анализ завершён', 'Результаты анализа сохранены.'),
    'PARTIAL': ('warning', 'Анализ частично завершён', 'Не все этапы выполнены. Доступные результаты можно просмотреть.'),
    'FAILED': ('error', 'Ошибка анализа', 'Не удалось завершить анализ.'),
    'CANCELLED': ('warning', 'Анализ остановлен', 'В папке могут остаться частичные результаты.'),
}

def play_notification_sound(kind):
    """Respect the OS sound scheme; never force playback of a custom sound."""
    try:
        import winsound
        sound={'info':winsound.MB_ICONASTERISK,
               'warning':winsound.MB_ICONEXCLAMATION,
               'error':winsound.MB_ICONHAND}[kind]
        winsound.MessageBeep(sound)
    except (ImportError, RuntimeError, OSError):
        pass


def export_completion_notice(outcomes,saved_paths):
    """One notification per export batch. Keep exact output paths in the log."""
    if not outcomes:return None
    if any(not x.endswith((': OK',': отменён')) for x in outcomes):
        message='\n'.join(outcomes)
        if saved_paths:message+='\n\nСохранено:\n'+'\n'.join(saved_paths)
        return 'warning','Экспорт TOML',message
    tomls=[Path(p).resolve() for p in saved_paths if Path(p).suffix.lower()=='.toml']
    if not tomls:return None  # All selected jobs were cancelled.
    partial=any(x.endswith(': отменён') for x in outcomes)
    message='Экспорт завершён частично.' if partial else 'Экспорт успешно завершён.'
    message+='\n\n'+'\n'.join(x[:-2]+'успешно' if x.endswith(': OK') else x for x in outcomes)
    if len(tomls)==1:
        message+='\n\nФайл сохранён:\n'+str(tomls[0])
    else:
        try:folder=os.path.commonpath([str(p.parent) for p in tomls])
        except ValueError:folder=None  # Different drives, no shared parent.
        if folder:message+='\n\nПапка сохранения:\n'+folder
        else:message+='\n\nФайлы сохранены:\n'+'\n'.join(map(str,tomls))
    return ('warning' if partial else 'info'),'Экспорт TOML',message
