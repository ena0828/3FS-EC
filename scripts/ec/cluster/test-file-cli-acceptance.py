"""Windows-safe pure control-flow tests; never starts a process or business RPC."""
import ast
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
from types import SimpleNamespace
import tempfile
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
CLI = HERE / 'file-cli-acceptance.py'
SPEC = importlib.util.spec_from_file_location('file_cli_acceptance', CLI)
driver = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(driver)
OP = '11111111-1111-4111-8111-111111111111'


def observation(published=False, cleaned=False, **updates):
    value = dict(operation=OP, length_decimal='101', observed=True, published=published,
                 aborted=False, all_cleanup_complete=cleaned, error_code=0)
    value.update(updates)
    return value


PENDING = (1, observation())
QUERY = (0, observation())
PUBLISHED = (0, observation(True))
CLEANED = (0, observation(True, True))


class W:
    @staticmethod
    def private_directory(path, create=False):
        if create:
            path.mkdir(parents=True)
        return path

    @staticmethod
    def write_exclusive(path, data):
        with path.open('xb') as output:
            output.write(data)

    @staticmethod
    def regular_bytes(path, limit):
        data = path.read_bytes()
        assert len(data) <= limit
        return data

    @staticmethod
    def unique_object(pairs):
        value = {}
        for key, item in pairs:
            if key in value:
                raise ValueError('duplicate key')
            value[key] = item
        return value

    @staticmethod
    def exact_numbers(value):
        if isinstance(value, dict):
            for item in value.values():
                W.exact_numbers(item)
        elif isinstance(value, list):
            for item in value:
                W.exact_numbers(item)
        elif isinstance(value, float):
            raise ValueError('float')

    json_data = staticmethod(lambda value: (json.dumps(value) + '\n').encode())


class Wrapper:
    @staticmethod
    def parser():
        return SimpleNamespace(parse_args=lambda arguments: arguments)

    @staticmethod
    def command(arguments):
        return ['fake-cli', *arguments, 'mode4-' + arguments[2]]


class Transport:
    def __init__(self, replies):
        self.replies = copy.deepcopy(replies)
        self.actions = []
        self.row_updates = {}
        self.exception = None
        self.extra_json = False
        self.mutate_record = False

    sync_parent = staticmethod(lambda _: None)
    hash_file = staticmethod(lambda _, path: hashlib.sha256(path.read_bytes()).hexdigest())

    def command(self, runner, w, argv):
        self.actions.append(argv[-1])
        index = len(runner.commands)
        code, value = self.replies.pop(0)
        row = dict(index=index, argv=argv, process_started=True, process_exited=True, returncode=code)
        row.update(self.row_updates)
        runner.commands.append(row)
        run = Path(argv[argv.index('--run-dir') + 1])
        run.mkdir(exist_ok=True)
        record = run / 'record.data'
        if not record.exists():
            record.write_bytes(b'fixed-test-record')
        elif self.mutate_record:
            record.write_bytes(b'wrong-test-record')
        text = json.dumps(value) + '\n'
        if self.extra_json:
            text += json.dumps(value) + '\n'
        log = runner.report / f'command-{index:03d}.log'
        log.write_text(text)
        if self.exception:
            raise RuntimeError(self.exception)
        if code:
            raise RuntimeError(f'Admin command failed; inspect {log}; no automatic retry or restoration')
        return text


class FileCliAcceptanceTests(unittest.TestCase):
    def harness(self, replies):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        report = root / 'report'
        report.mkdir()
        runner = SimpleNamespace(root=root, report=report, child=None, commands=[], stop_requested=False)
        transport = Transport(replies)
        accepted = driver.Acceptance(W, transport, Wrapper, runner, root / 'phase', 'label', 'basic')
        return accepted, transport, runner

    def test_immediate_publication_keeps_three_strict_commands(self):
        a, transport, _ = self.harness([PUBLISHED, PUBLISHED, CLEANED])
        a.truncate('cut', a.runs / 'session', 101)
        self.assertEqual(transport.actions, ['mode4-truncate', 'mode4-resume-truncate', 'mode4-close-truncate-debt'])
        self.assertTrue(all(item['checks_complete'] for item in a.steps))

    def test_pending_query_resume_keeps_nonzero_evidence_and_same_run(self):
        a, transport, runner = self.harness([PENDING, QUERY, PENDING, PUBLISHED, PUBLISHED, CLEANED])
        with patch.object(driver.time, 'sleep'):
            a.truncate('cut', a.runs / 'session', 101)
        self.assertEqual(transport.actions, ['mode4-truncate', 'mode4-query-truncate', 'mode4-resume-truncate',
                                            'mode4-resume-truncate', 'mode4-resume-truncate', 'mode4-close-truncate-debt'])
        self.assertEqual([item['returncode'] for item in runner.commands], [1, 0, 1, 0, 0, 0])
        self.assertEqual([item['index'] for item in a.steps if item.get('accepted_pending')], [0, 2])
        self.assertEqual({item['run'] for item in a.steps}, {str(a.runs / 'cut')})
        self.assertTrue(all(item['checks_complete'] for item in a.steps))
        saved = json.loads((runner.report / 'step-000-observed.json').read_text())
        self.assertEqual(saved['process']['returncode'], 1)
        self.assertFalse(saved['checks_complete'])

    def test_query_publication_does_not_issue_an_extra_advance(self):
        a, transport, _ = self.harness([PENDING, PUBLISHED, PUBLISHED, CLEANED])
        a.truncate('cut', a.runs / 'session', 101)
        self.assertEqual(transport.actions.count('mode4-resume-truncate'), 1)  # strict terminal replay

    def test_query_exit_zero_is_not_publication_and_resumes_are_bounded(self):
        a, transport, _ = self.harness([PENDING, QUERY] + [PENDING] * 64)
        with patch.object(driver.time, 'sleep'), patch.object(driver.time, 'monotonic', return_value=0):
            with self.assertRaisesRegex(RuntimeError, '64 continuations'):
                a.truncate('cut', a.runs / 'session', 101)
        self.assertEqual(transport.actions.count('mode4-resume-truncate'), 64)
        self.assertNotIn('mode4-close-truncate-debt', transport.actions)

    def test_expired_start_window_sends_no_resume_or_cleanup(self):
        a, transport, _ = self.harness([PENDING, QUERY])
        with patch.object(driver.time, 'monotonic', side_effect=[0, 61]):
            with self.assertRaisesRegex(RuntimeError, 'start window'):
                a.truncate('cut', a.runs / 'session', 101)
        self.assertEqual(transport.actions, ['mode4-truncate', 'mode4-query-truncate'])

    def test_nonterminal_whitelist_rejects_business_or_shape_errors(self):
        mutations = [dict(error_code=1), dict(error_code=False), dict(observed=False), dict(observed=1),
                     dict(aborted=True), dict(published=True), dict(published=0), dict(all_cleanup_complete=True),
                     dict(length_decimal='102'), dict(length_decimal=101), dict(operation=''),
                     dict(operation='00000000-0000-0000-0000-000000000000'), dict(extra='field')]
        for mutation in mutations:
            with self.subTest(mutation=mutation):
                a, transport, _ = self.harness([(1, observation(**mutation))])
                with self.assertRaises((RuntimeError, ValueError)):
                    a.truncate('cut', a.runs / 'session', 101)
                self.assertEqual(transport.actions, ['mode4-truncate'])

    def test_exit_and_ownership_errors_cannot_become_pending(self):
        for updates in [dict(returncode=2), dict(returncode=True), dict(process_started=False),
                        dict(process_exited=False), dict(argv=['wrong'])]:
            with self.subTest(updates=updates):
                a, transport, _ = self.harness([PENDING])
                transport.row_updates = updates
                with self.assertRaises(RuntimeError):
                    a.truncate('cut', a.runs / 'session', 101)
                self.assertEqual(len(transport.actions), 1)

    def test_changed_operation_stops_before_cleanup(self):
        wrong = observation(operation='22222222-2222-4222-8222-222222222222')
        for replies in [[PENDING, (0, wrong)], [PENDING, QUERY, (1, wrong)]]:
            with self.subTest(replies=replies):
                a, transport, _ = self.harness(replies)
                with self.assertRaisesRegex(RuntimeError, 'operation changed'):
                    a.truncate('cut', a.runs / 'session', 101)
                self.assertNotIn('mode4-close-truncate-debt', transport.actions)

    def test_unrelated_transport_error_and_multiple_json_are_not_swallowed(self):
        for extra, error in [(True, None), (False, 'event write failed')]:
            with self.subTest(extra=extra, error=error):
                a, transport, _ = self.harness([PENDING])
                transport.extra_json, transport.exception = extra, error
                with self.assertRaises(RuntimeError):
                    a.truncate('cut', a.runs / 'session', 101)
                self.assertEqual(len(transport.actions), 1)

    def test_terminal_replay_exit_one_is_never_continued(self):
        a, transport, _ = self.harness([PUBLISHED, PENDING])
        with self.assertRaisesRegex(RuntimeError, 'Admin command failed'):
            a.truncate('cut', a.runs / 'session', 101)
        self.assertEqual(len(transport.actions), 2)
        self.assertNotIn('mode4-close-truncate-debt', transport.actions)

    def test_append_nonzero_has_no_pending_exemption(self):
        a, transport, _ = self.harness([PENDING])
        with self.assertRaisesRegex(RuntimeError, 'Admin command failed'):
            a.one('resume-append', a.runs / 'append')
        self.assertNotIn('accepted_pending', a.steps[0])

    def test_changed_journal_record_fails_same_run_guard(self):
        a, transport, _ = self.harness([PENDING, QUERY])
        transport.mutate_record = True
        with self.assertRaisesRegex(RuntimeError, 'Fixed journal body changed'):
            a.truncate('cut', a.runs / 'session', 101)
        self.assertEqual(len(transport.actions), 2)

    def full_case(self, strategy='pipeline', count=1):
        # Model two already validated, released snapshot exports. The second
        # stripe and the logical contents must survive the entire repair.
        session = dict(client_namespace='client', session='session', inode_decimal='9', incarnation='file')
        before = dict(cluster='cluster', owner={'client_namespace': 'client'},
                      root=dict(node='old-root', sequence_decimal='3', epoch_decimal='2'),
                      revisions=[dict(stripe_decimal=str(stripe), generation_decimal='1', revision_decimal='2',
                                      logical_length_decimal='1310720' if stripe == 0 else '257',
                                      content_sha256='a' * 64,
                                      allocations=[dict(shard=i, allocation=f'old-{stripe}-{i}') for i in range(12)],
                                      endpoints=[dict(shard=i, origin_operation='write', node_decimal='1')
                                                 for i in range(12)]) for stripe in range(2)])
        after = copy.deepcopy(before)
        after['root'].update(node='new-root', sequence_decimal='4')
        row = after['revisions'][0]
        row['revision_decimal'] = '5'
        for i in range(12):
            row['allocations'][i]['allocation'] = f'new-{i}'
            row['endpoints'][i]['origin_operation'] = 'child'
        value = dict(**session, schema=1, cluster='cluster', operation=OP, child='child', plan='plan',
                     source_pin='pin', captured_root='old-root', captured_sequence_decimal='3', captured_epoch_decimal='2',
                     stripe_decimal='0', replacement_mask_decimal='1' if count == 1 else '3', strategy=strategy,
                     repair_layout='full', delivery='return', window=2, source_order=list(range(count, count + 10)),
                     observed=True, revalidated=True, published=True, state='Published', failure=None,
                     output_drained=True, output_closing=False, source_released=False, all_cleanup_complete=False)
        replies = [(0, dict(value, command='mode4-' + action))
                   for action in ('repair', 'resume-repair', 'query-repair', 'close-repair-debt')]
        replies[2][1]['journal_data_complete'] = True
        replies[3][1].update(source_released=True, all_cleanup_complete=True)
        a, transport, runner = self.harness(replies)

        def execute():
            with patch.object(a, 'repair_snapshot', return_value=after):
                return a.repair_full(a.runs / 'session', session, 131072, b'payload', before, strategy, count)

        return execute, transport.replies, before, after, runner

    def test_default_full_repair_verifies_all_bindings_for_every_strategy_and_mask(self):
        for strategy in ('central', 'pipeline', 'helper'):
            for count in (1, 2):
                with self.subTest(strategy=strategy, count=count):
                    execute, _, before, after, runner = self.full_case(strategy, count)
                    self.assertEqual(execute(), after)
                    self.assertEqual([item['argv'][-1] for item in runner.commands],
                                     ['mode4-repair', 'mode4-resume-repair', 'mode4-query-repair',
                                      'mode4-close-repair-debt'])
                    args = runner.commands[0]['argv']
                    self.assertNotIn('--layout', args)
                    self.assertEqual(args[args.index('--targets') + 1], '0' if count == 1 else '0,1')
                    self.assertEqual(args[args.index('--sources') + 1], ','.join(map(str, range(count, count + 10))))
                    saved = json.loads((runner.report / f'{strategy}-repair-{count}-binding-check.json').read_text())
                    self.assertEqual((saved['before'], saved['after']), (before, after))
                    self.assertEqual(saved['replacement_shards'], list(range(12)))
                    self.assertEqual(saved['inherited_shards'], [])
                    self.assertFalse(saved['physical_fragment_readback_performed'])

    def test_default_full_repair_checks_selection_and_identity_through_cleanup(self):
        mutations = [(step, 'repair_layout', 'shared') for step in range(4)] + [
            (0, 'session', 'other'), (0, 'captured_root', 'other'), (0, 'captured_sequence_decimal', '1'),
            (0, 'captured_epoch_decimal', '1'), (0, 'cluster', 'other'), (0, 'replacement_mask_decimal', '3'),
            (1, 'command', 'mode4-repair'), (1, 'strategy', 'central'), (1, 'plan', 'other'),
            (2, 'journal_data_complete', False), (2, 'source_order', [True, *range(2, 11)]),
            (3, 'window', 1), (3, 'delivery', 'direct'), (3, 'child', 'other'), (3, 'stripe_decimal', '1')]
        for step, key, wrong in mutations:
            with self.subTest(step=step, key=key):
                execute, replies, _, _, runner = self.full_case()
                replies[step][1][key] = wrong
                with self.assertRaises(RuntimeError):
                    execute()
                self.assertEqual(len(runner.commands), step + 1)
                self.assertFalse(list(runner.report.glob('*-binding-check.json')))

    def test_default_full_repair_rejects_wrong_root_content_or_physical_bindings(self):
        for path, wrong in [
                (('root', 'sequence_decimal'), '5'), (('root', 'epoch_decimal'), '3'), (('root', 'node'), 'old-root'),
                (('revisions', 0, 'generation_decimal'), '2'), (('revisions', 0, 'revision_decimal'), '2'),
                (('revisions', 0, 'content_sha256'), 'b' * 64), (('revisions', 1, 'revision_decimal'), '6'),
                (('revisions', 0, 'allocations', 11, 'allocation'), 'old-0-11'),
                (('revisions', 0, 'allocations', 0, 'allocation'), 'old-0-7'),
                (('revisions', 0, 'endpoints', 10, 'origin_operation'), 'other')]:
            with self.subTest(path=path):
                execute, _, _, after, runner = self.full_case()
                target = after
                for key in path[:-1]:
                    target = target[key]
                target[path[-1]] = wrong
                with self.assertRaises(RuntimeError):
                    execute()
                self.assertFalse(list(runner.report.glob('*-binding-check.json')))

    def test_shared_repair_still_requires_unchanged_healthy_endpoints(self):
        _, _, before, after, _ = self.full_case()
        for key in ('allocations', 'endpoints'):
            after['revisions'][0][key][1:11] = copy.deepcopy(before['revisions'][0][key][1:11])
        check = driver.Acceptance.repair_bindings
        self.assertEqual(check(before, after, 'child', (0, 11)), (list(range(1, 11)), [0, 11]))
        with self.assertRaises(RuntimeError):
            check(before, after, 'child', range(12))
        after['revisions'][0]['endpoints'][7]['node_decimal'] = '2'
        with self.assertRaises(RuntimeError):
            check(before, after, 'child', (0, 11))

    def test_packaging_explicit_opt_in_and_missing_helper_fail_preflight(self):
        path = HERE.parent / 'package-services.py'
        main = next(node for node in ast.parse(path.read_text()).body
                    if isinstance(node, ast.FunctionDef) and node.name == 'main')
        blocks = [node for node in main.body if isinstance(node, ast.If) and
                  ast.unparse(node.test) in ("bundle_manifest.get('file_api') is True", 'args.ec_file_mount')]
        self.assertEqual(len(blocks), 2)
        code = compile(ast.fix_missing_locations(ast.Module(body=blocks, type_ignores=[])), '<package-preflight>', 'exec')
        with tempfile.TemporaryDirectory() as temp:
            package = Path(temp) / 'package-services.py'
            sources = package.with_name('cluster')
            sources.mkdir()
            api = ['file-cli-acceptance.py', 'tree-gc-acceptance.py', 'kv-replay.py', 'kv-replay-native.py']
            mount_scripts = ['prepare-fuse-file.py', 'prepare-fuse-read.py', 'generate.py', 'native_v2_config.py',
                             'mode4-mount-acceptance.py', 'mode4-usrbio-acceptance.py', 'fuse-read-acceptance.py',
                             'mode4-lifecycle-acceptance.py']
            for name in api + mount_scripts:
                (sources / name).write_text('# source')
            traces = package.with_name('traces')
            (traces / 'inputs').mkdir(parents=True)
            (traces / 'licenses').mkdir()
            modules = ['kv_trace.py', 'replay_input.py', 'replay_model.py']
            for name in modules:
                (traces / name).write_text('# source')
            for name in ['b.source.json', 'unrelated.json', 'a.source.json']:
                (traces / 'inputs' / name).write_text('{}')
            (traces / 'licenses/Qwen-Bailian-LICENSE').write_text('license')
            common = [('scripts/' + n, 'script') for n in api + modules]
            common += [('scripts/trace-inputs/' + n, 'source-descriptor') for n in ('a.source.json', 'b.source.json')]
            common += [('scripts/trace-inputs/Qwen-Bailian-LICENSE', 'license')]
            mounted = common + [('scripts/' + n, 'script') for n in mount_scripts]

            def include(source, relative, kind):
                self.assertTrue(source.is_file(), source)
                self.assertEqual(source.name, Path(relative).name)
                copied.append((relative, kind))

            for file_api, mount, expected in [(False, False, []), (True, False, common), (True, True, mounted)]:
                copied = []
                env = dict(Path=Path, __file__=str(package), bundle_manifest={'file_api': file_api},
                           args=SimpleNamespace(ec_file_mount=mount), include=include)
                exec(code, env)
                self.assertEqual(copied, expected)
            for name in api:
                with self.subTest(missing=name):
                    (sources / name).unlink()
                    with self.assertRaisesRegex(RuntimeError, 'Missing file API acceptance source'):
                        exec(code, env)
                    (sources / name).write_text('# source')
            (sources / 'fuse-read-acceptance.py').unlink()
            with self.assertRaisesRegex(RuntimeError, 'Missing mode4 preparation source'):
                exec(code, env)


if __name__ == '__main__':
    unittest.main()
