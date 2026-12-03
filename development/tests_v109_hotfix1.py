"""Regression fixtures derived from the real ExportUsageSites.java offset convention.

The Java exporter probes inspected = slot - step * ptrSize and writes
slot_offset = step * ptrSize. These fixtures intentionally encode that exact
wire format, rather than inventing a Python-centric offset convention.
"""
import csv
import json
import tempfile
import unittest
from pathlib import Path

from app.analysis.table_identity import (compare_candidate, grouped_references,
                            inspect_grouped_references,build_table_identity_review,
                            write_table_identity_review)
from tests_v109 import make_table, make_use, ref


class TableIdentityHotfixTests(unittest.TestCase):
    def setUp(self):
        self.old = make_table('0x1234',slot='0xA018',start='0xA000',end='0xA040')
        self.new = make_table('0x4321',slot='0xB018',start='0xB000',end='0xB040')
        self.anchors={'0xAABB':{'target':'0xCCDD'}}

    def compare(self, old_ref, new_ref, old_table=None, new_table=None):
        return compare_candidate('0x1234','0x4321',make_use([old_ref]),make_use([new_ref]),
            old_table if old_table is not None else self.old,
            new_table if new_table is not None else self.new,self.anchors)

    def test_pre_filter_total_is_not_truncated_status(self):
        # Java's ordered.size() counts raw slots; makeSlot() filters some.
        old={**self.old, 'table_slots_total':5}
        new={**self.new, 'table_slots_total':9}
        result=self.compare(ref('0xAABB','0xA018'),ref('0xCCDD','0xB018'),old,new)
        self.assertEqual(result['status'],'EXACT_SLOT_CONTEXT_REVIEW')
        self.assertEqual(result['exact_slot_owners'],1)
        self.assertIn('SOURCE:FILTERED_RAW_SLOTS:4',result['export_warnings'])
        self.assertIn('TARGET:FILTERED_RAW_SLOTS:8',result['export_warnings'])
        self.assertEqual(result['source_export_diagnostics']['stats']['raw_slot_locations'],5)
        self.assertEqual(result['source_export_diagnostics']['stats']['validated_slots'],1)

    def test_bad_raw_count_is_real_export_error(self):
        bad={**self.old, 'table_slots_total':0}
        result=self.compare(ref('0xAABB','0xA018'),ref('0xCCDD','0xB018'),bad)
        self.assertEqual(result['status'],'INSUFFICIENT_EXPORT')
        self.assertIn('SOURCE:INVALID_RAW_SLOT_COUNT',result['export_errors'])

    def test_truncated_status_remains_fatal_despite_filtered_total(self):
        bad={**self.old,'status':'TRUNCATED','table_slots_total':7}
        result=self.compare(ref('0xAABB','0xA018'),ref('0xCCDD','0xB018'),bad)
        self.assertEqual(result['status'],'INSUFFICIENT_EXPORT')
        self.assertIn('SOURCE:TABLE_STATUS_TRUNCATED',result['export_errors'])

    def test_scan_incomplete_is_fatal_and_explained(self):
        bad={**self.old,'scan_complete':False}
        result=self.compare(ref('0xAABB','0xA018'),ref('0xCCDD','0xB018'),bad)
        self.assertIn('SOURCE:TABLE_SCAN_NOT_COMPLETE',result['export_errors'])

    def test_request_selection_mismatch_is_not_silently_compared(self):
        use={**make_use([ref('0xAABB','0xA018')]),'requested_slots':2}
        grouped,diag=inspect_grouped_references(use,self.old)
        self.assertIsNone(grouped)
        self.assertIn('USAGE_SLOT_SELECTION_MISMATCH',diag['errors'])

    def test_positive_offset_means_ref_to_left_slot(self):
        # Real Java record for step=1: inspected slot=0xA018 - 8 = 0xA010.
        group,diag=inspect_grouped_references(make_use([ref('0xAABB','0xA018',8)]),self.old)
        self.assertEqual(diag['errors'],[])
        self.assertEqual(group['0xAABB'][0]['referenced_rva'],'0xA010')
        self.assertEqual(group['0xAABB'][0]['referenced_index'],2)
        self.assertFalse(group['0xAABB'][0]['exact_slot'])

    def test_negative_offset_means_ref_to_right_slot(self):
        # Real Java record for step=-2: inspected slot=0xA018 + 16=0xA028.
        group,_=inspect_grouped_references(make_use([ref('0xAABB','0xA018',-16)]),self.old)
        self.assertEqual(group['0xAABB'][0]['referenced_rva'],'0xA028')
        self.assertEqual(group['0xAABB'][0]['referenced_index'],5)

    def test_offsets_outside_run_are_rejected_both_directions(self):
        refs=[ref('0xAABB','0xA018',256),ref('0xAABB','0xA018',-256)]
        group,diag=inspect_grouped_references(make_use(refs),self.old)
        self.assertEqual(len(group),0)
        self.assertEqual(diag['stats']['rejected_references']['REFERENCE_OUTSIDE_RUN'],2)
        self.assertIn('NO_REFERENCES_IN_VALID_POINTER_RUNS',diag['warnings'])

    def test_rejected_single_slot_not_treated_as_valid_array(self):
        slot={**self.old['table_slots'][0],'kind':'SINGLE_POINTER'}
        group,diag=inspect_grouped_references(make_use([ref('0xAABB','0xA018')]),
                                               {**self.old,'table_slots':[slot]})
        self.assertEqual(len(group),0)
        self.assertEqual(diag['stats']['rejected_references']['SINGLE_POINTER_NOT_ARRAY'],1)

    def test_absence_of_usage_not_confused_with_broken_export(self):
        result=self.compare(ref('0xAABB','0xA018'),ref('0xCCDD','0xB018'),
                            self.old, {**self.new,'table_slots':[], 'table_slots_total':0})
        self.assertEqual(result['status'],'NO_TABLE_USE_MATCH')
        self.assertEqual(result['export_errors'],[])
        self.assertIn('TARGET:NO_VALIDATED_POINTER_SLOTS',result['export_warnings'])

    def test_reports_include_candidate_reasons_and_export_diagnostics(self):
        groups=[{'source_rva':'0x1234','names':['Test'], 'sections':['0x55'],
                 'target_rvas':['0x4321'], 'upstream_incomplete':False}]
        table={**self.old,'table_slots_total':3}
        review=build_table_identity_review(groups, {'0x1234':make_use([ref('0xAABB','0xA018',8)])},
                         {'0x4321':make_use([ref('0xCCDD','0xB018',8)])},
                         {'0x1234':table}, {'0x4321':self.new},self.anchors)
        with tempfile.TemporaryDirectory() as tmp:
            result=write_table_identity_review(tmp,review)
            self.assertEqual(len(result['files']),5)
            with (Path(tmp)/'table_identity_candidates.csv').open(encoding='utf-8-sig',newline='') as f:
                row=list(csv.DictReader(f))[0]
            self.assertIn('SOURCE:FILTERED_RAW_SLOTS:2',row['export_warnings'])
            with (Path(tmp)/'table_identity_export_diagnostics.csv').open(encoding='utf-8-sig',newline='') as f:
                rows=list(csv.DictReader(f))
            self.assertEqual(len(rows),2)
            self.assertEqual(rows[0]['raw_slot_locations'],'3')
            self.assertEqual(rows[0]['accepted_references'],'1')
            self.assertEqual(rows[0]['unique_owners'],'1')

    def test_java_wire_contract_uses_subtraction(self):
        # Guard against diverging source-level protocols in next releases.
        java=(Path(__file__).parent.parent/'ghidra_scripts/ExportUsageSites.java').read_text(encoding='utf-8')
        self.assertIn('slot.addNoWrap(-((long)step)*ptrSize)',java)
        self.assertIn('(step*ptrSize)',java)

if __name__=='__main__':unittest.main()
