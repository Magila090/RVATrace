# @runtime Jython
#@category DLL Analyzer
# Ghidra Headless / Jython 2.7. Read-only analysis; no changes to the binaries or BSim DB.
# Arguments: <output_json> <database_mv_db> [min_similarity] [max_per_function]
import codecs
import json
import os
import re
import traceback

from ghidra.features.bsim.query import BSimClientFactory, GenSignatures
from ghidra.features.bsim.query.protocol import QueryNearest


def h2_url(filename):
    path = os.path.abspath(filename)
    if not path.lower().endswith('.mv.db'):
        raise ValueError('Expected a *.mv.db H2 database: %s' % path)
    if not os.path.isfile(path):
        raise ValueError('H2 BSim database does not exist: %s' % path)
    base = path[:-6].replace('\\', '/')
    if re.match(r'^[A-Za-z]:/', base):
        return 'file:/' + base
    return 'file:' + base


def num_hex(n):
    return '0x%X' % (int(n) & 0xffffffffffffffff)


def safe_text(x):
    return unicode(x) if x is not None else u''


def do_query():
    args = getScriptArgs()
    if len(args) < 2:
        raise ValueError('Usage: QueryBSimInventory.py <json> <db.mv.db> [min_similarity] [max_per_function]')
    out_path = args[0]
    db_url = h2_url(args[1])
    min_similarity = float(args[2]) if len(args) > 2 else 0.7
    max_results = int(args[3]) if len(args) > 3 else 10
    if not 0.0 <= min_similarity <= 1.0 or not 1 <= max_results <= 100:
        raise ValueError('min_similarity must be 0..1, max_per_function 1..100')

    db = BSimClientFactory.buildClient(BSimClientFactory.deriveBSimURL(db_url), False)
    if db is None:
        raise ValueError('Cannot create BSim client')
    gensig = None
    try:
        if not db.initialize():
            raise ValueError('BSim connection error: %s' % db.getLastError().message)
        dbinfo = db.getInfo()
        if dbinfo is None:
            raise ValueError('Cannot read BSim database metadata')
        gensig = GenSignatures(dbinfo.trackcallgraph)
        gensig.setVectorFactory(db.getLSHVectorFactory())
        gensig.openProgram(currentProgram, None, None, None, None, None)
        fman = currentProgram.getFunctionManager()
        total = fman.getFunctionCount()
        print('BSIM_ANALYZER: generating signatures for %d new-binary functions' % total)
        gensig.scanFunctions(fman.getFunctions(True), total, monitor)
        managed = gensig.getDescriptionManager()
        print('BSIM_ANALYZER: %d query signatures generated' % managed.numFunctions())

        q = QueryNearest()
        q.manage = managed
        q.max = max_results
        q.thresh = min_similarity
        q.signifthresh = 0.0
        print('BSIM_ANALYZER: querying existing H2 database; this may take some time')
        response = db.query(q)
        if response is None:
            raise ValueError('BSim query failed: %s' % db.getLastError().message)

        image_base = currentProgram.getImageBase().getOffset()
        result_map = {}
        for func in fman.getFunctions(True):
            if not func.isExternal():
                addr = func.getEntryPoint().getOffset()
                rva = num_hex(addr - image_base)
                result_map[rva] = {
                    'name': safe_text(func.getName()), 'rva': rva,
                    'address': num_hex(addr), 'matches': []
                }

        for sim in response.result:
            base = sim.getBase()
            rva = num_hex(base.getAddress() - image_base)
            rec = result_map.get(rva)
            if rec is None:
                rec = {'name': safe_text(base.getFunctionName()), 'rva': rva,
                       'address': num_hex(base.getAddress()), 'matches': []}
                result_map[rva] = rec
            for note in sim:
                fd = note.getFunctionDescription()
                exe = fd.getExecutableRecord()
                rec['matches'].append({
                    'reference_name': safe_text(fd.getFunctionName()),
                    'reference_address': num_hex(fd.getAddress()),
                    'reference_executable': safe_text(exe.getNameExec()),
                    'reference_md5': safe_text(exe.getMd5()),
                    'similarity': float(note.getSimilarity()),
                    'confidence': float(note.getSignificance())
                })

        for rec in result_map.values():
            rec['matches'].sort(key=lambda row: (-row['similarity'], -row['confidence']))
        functions = sorted(result_map.values(), key=lambda f: int(f['rva'], 16))
        result = {
            'status': 'ok',
            'program': safe_text(currentProgram.getName()),
            'target_md5': safe_text(currentProgram.getExecutableMD5()).lower(),
            'input': safe_text(currentProgram.getExecutablePath()),
            'image_base': num_hex(image_base),
            'bsim_database': db_url,
            'similarity_threshold': min_similarity,
            'max_results': max_results,
            'function_count': len(functions),
            'functions': functions
        }
        parent = os.path.dirname(os.path.abspath(out_path))
        if not os.path.isdir(parent):
            os.makedirs(parent)
        with codecs.open(out_path, 'w', 'utf-8') as out:
            out.write(json.dumps(result, ensure_ascii=False, indent=1))
        print('BSIM_ANALYZER_OK: %s (%d functions)' % (out_path, len(functions)))
    finally:
        if gensig is not None:
            gensig.dispose()
        db.close()

try:
    do_query()
except Exception:
    print('BSIM_ANALYZER_ERROR: ' + traceback.format_exc())
    raise
