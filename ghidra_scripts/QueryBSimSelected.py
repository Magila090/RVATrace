# @runtime Jython
#@category DLL Analyzer
# Read-only targeted BSim query. Source: known analyzed DLL; H2 database: target DLL.
# Args: <output_json> <target_db.mv.db> <source_rvas_json> <target_image_base_hex> <target_md5> [sim] [maxhits]
import codecs
import json
import os
import re
import traceback
from java.util import ArrayList
from ghidra.features.bsim.query import BSimClientFactory, GenSignatures
from ghidra.features.bsim.query.protocol import QueryNearest


def h2_url(path):
    path = os.path.abspath(path)
    if not path.lower().endswith('.mv.db') or not os.path.isfile(path):
        raise ValueError('Not a readable H2 BSim database: ' + path)
    prefix = path[:-6].replace('\\', '/')
    return ('file:/' if re.match(r'^[A-Za-z]:/', prefix) else 'file:') + prefix


def h(n):
    return '0x%X' % int(n)


def run():
    args = getScriptArgs()
    if len(args) < 5:
        raise ValueError('Usage: QueryBSimSelected.py <out> <db> <rvas.json> <target_image_base> <target_md5> [sim] [max]')
    out, db_path, selected_file, base_text, md5 = args[:5]
    target_image_base = int(base_text, 0)
    md5 = md5.lower()
    sim = float(args[5]) if len(args) > 5 else 0.7
    maxhits = int(args[6]) if len(args) > 6 else 32
    if not (0 <= sim <= 1 and 1 <= maxhits <= 100):
        raise ValueError('Invalid BSim query parameters')
    requested = json.load(codecs.open(selected_file, 'r', 'utf-8'))
    if not isinstance(requested, list) or not requested:
        raise ValueError('Expected nonempty selected RVA JSON list')
    source_md5 = str(currentProgram.getExecutableMD5()).lower()
    image_base = currentProgram.getImageBase()
    fm = currentProgram.getFunctionManager()
    select_functions = ArrayList()
    result = {}
    skipped = []
    for raw in requested:
        rva = int(raw, 0)
        if rva < 0 or rva > 0xffffffff:
            raise ValueError('Bad RVA: ' + str(raw))
        fun = fm.getFunctionAt(image_base.add(rva))
        if fun is None or fun.isExternal():
            skipped.append(h(rva))
        else:
            select_functions.add(fun)
            result[h(rva)] = {'source_rva': h(rva), 'matches': []}
    print('BSIM_SELECTED: requested=%d query_functions=%d not_at_function_start=%d' %
          (len(requested), select_functions.size(), len(skipped)))

    client = BSimClientFactory.buildClient(BSimClientFactory.deriveBSimURL(h2_url(db_path)), False)
    if client is None:
        raise ValueError('Unable to initialize BSim client')
    gensig = None
    try:
        if not client.initialize():
            raise ValueError('BSim database connection failed')
        dbinfo = client.getInfo()
        if dbinfo is None:
            raise ValueError('No BSim DB metadata')
        if select_functions.size() > 0:
            gensig = GenSignatures(dbinfo.trackcallgraph)
            gensig.setVectorFactory(client.getLSHVectorFactory())
            gensig.openProgram(currentProgram, None, None, None, None, None)
            gensig.scanFunctions(select_functions.iterator(), select_functions.size(), monitor)
            manage = gensig.getDescriptionManager()
            if manage.numFunctions() > 0:
                query = QueryNearest()
                query.manage = manage
                query.max = maxhits
                query.thresh = sim
                query.signifthresh = 0.0
                answer = query.execute(client)
                if answer is None:
                    raise ValueError('BSim query returned no response')
                for similarities in answer.result:
                    src_rva = h(similarities.getBase().getAddress() - image_base.getOffset())
                    entry = result.get(src_rva)
                    if entry is None:
                        continue
                    for hit in similarities:
                        desc = hit.getFunctionDescription()
                        exe = desc.getExecutableRecord()
                        hit_md5 = unicode(exe.getMd5()).lower()
                        if hit_md5 != md5:
                            continue
                        dst_rva = desc.getAddress() - target_image_base
                        if dst_rva < 0 or dst_rva > 0xffffffff:
                            continue
                        entry['matches'].append({
                            'target_rva': h(dst_rva), 'target_md5': hit_md5,
                            'similarity': float(hit.getSimilarity()),
                            'confidence': float(hit.getSignificance())
                        })
        for entry in result.values():
            entry['matches'].sort(key=lambda v: (-v['similarity'], -v['confidence'], v['target_rva']))
        output = {'status': 'ok', 'schema': 'bsim_selected_v1',
                  'source_md5': source_md5, 'target_md5': md5,
                  'source_image_base': h(image_base.getOffset()),
                  'target_image_base': h(target_image_base),
                  'selected_rvas': [h(int(x, 0)) for x in requested],
                  'not_function_start': skipped,
                  'similarity_threshold': sim, 'max_results': maxhits,
                  'functions': [result[k] for k in sorted(result, key=lambda s: int(s, 16))]}
        parent = os.path.dirname(os.path.abspath(out))
        if not os.path.isdir(parent):
            os.makedirs(parent)
        with codecs.open(out, 'w', 'utf-8') as fp:
            fp.write(json.dumps(output, ensure_ascii=False))
        print('BSIM_SELECTED_OK: %d queried source functions; %d matching hits' %
              (len(output['functions']), sum(len(i['matches']) for i in output['functions'])))
    finally:
        if gensig is not None:
            gensig.dispose()
        client.close()

try:
    run()
except Exception:
    print('BSIM_SELECTED_ERROR: ' + traceback.format_exc())
    raise
