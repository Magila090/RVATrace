"""Sequential GUI batch orchestration, independent of the pair analyzer."""
from pathlib import Path
from app.core.cache_engine import atomic_json
import traceback
from app.core.analysis_control import current, AnalysisCancelled


def run_batch(run_pair, jobs, base, progress, on_pair=None):
    base=Path(base)
    manifest={'status':'RUNNING','pairs':{}}
    control=current()
    for index,(slot, values, kwargs, selected) in enumerate(jobs):
        if control and control.event.is_set():
            item={'status':'NOT_STARTED','result_dir':'','description':'Отменено до запуска'}
            manifest['pairs'][slot]=item
            if on_pair:on_pair(slot,item['status'],item,index)
            continue
        folder=base/slot
        folder.mkdir(exist_ok=False)
        if on_pair: on_pair(slot,'RUNNING',None,len(manifest['pairs']))
        progress(f'[{slot}] Начало анализа')
        try:
            if control:control.start_pair(index,slot)
            summary=run_pair(*values,str(folder),progress=lambda msg:progress(f'[{slot}] {msg}'),**kwargs)
            pipeline=summary.get('pipeline') or {}
            status='OK' if pipeline.get('status')=='OK' else 'PARTIAL'
            final=summary.get('final_rva_v158') or {}
            intf=summary.get('interface_toml_v159') or {}
            desc=f"RVA: {final.get('mapped','—')}/{final.get('total','—')}; таблицы: {intf.get('resolved_tables','—')}/{intf.get('interfaces','—')}; методы: {intf.get('mapped_methods','—')}/{intf.get('methods','—')}"
            if 'nonunique_signatures' in final:desc+=f"; неуникальные SIG: {final['nonunique_signatures']}"
            item={'status':status,'result_dir':str(folder),'description':desc,'pipeline':pipeline}
        except AnalysisCancelled:
            item={'status':'CANCELLED','result_dir':str(folder),'description':'Анализ остановлен'}
            atomic_json(folder/'pipeline_status.json',{'status':'CANCELLED'})
        except Exception as exc:
            progress(f'[{slot}] '+traceback.format_exc())
            item={'status':'FAILED','result_dir':str(folder),'description':str(exc)}
            atomic_json(folder/'pipeline_failure.json',{'status':'FAILED','error':str(exc),'selected_options':selected})
        manifest['pairs'][slot]=item
        if control and item['status'] not in ('CANCELLED','FAILED'):control.pair_done()
        if on_pair: on_pair(slot,item['status'],item,sum(x['status'] not in ('CANCELLED','NOT_STARTED') for x in manifest['pairs'].values()))
        atomic_json(base/'batch_summary.json',manifest)
    statuses=[x['status'] for x in manifest['pairs'].values()]
    manifest['status']='CANCELLED' if any(x in ('CANCELLED','NOT_STARTED') for x in statuses) else 'OK' if all(x=='OK' for x in statuses) else ('FAILED' if all(x=='FAILED' for x in statuses) else 'PARTIAL')
    atomic_json(base/'batch_summary.json',manifest)
    return manifest
