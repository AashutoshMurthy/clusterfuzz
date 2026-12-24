# Copyright 2019 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#      http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
"""Tests for jobs."""
import collections
import string
import unittest
from unittest import mock

import flask
import webtest

from clusterfuzz._internal.datastore import data_types
from clusterfuzz._internal.tests.test_libs import helpers as test_helpers
from clusterfuzz._internal.tests.test_libs import test_utils
from handlers import jobs
from libs import form


@test_utils.with_cloud_emulators('datastore')
class JobsTest(unittest.TestCase):
  """Jobs tests."""

  def setUp(self):
    test_helpers.patch(self, [
        'libs.access.has_access',
        'libs.access.get_access',
        'libs.helpers.get_user_email',
        'libs.gcs.prepare_blob_upload',
    ])
    self.mock.prepare_blob_upload.return_value = (
        collections.namedtuple('GcsUpload', [])())
    flaskapp = flask.Flask('testflask')
    flaskapp.add_url_rule('/', view_func=jobs.JsonHandler.as_view('/'))
    self.app = webtest.TestApp(flaskapp)

  def _create_job(self,
                  name,
                  environment_string,
                  description='',
                  platform='LINUX'):
    """Create a test job."""
    job = data_types.Job()
    job.name = name
    if environment_string.strip():
      job.environment_string = environment_string
    job.platform = platform
    job.descripton = description
    job.put()

    return job

  def test_post(self):
    """Test post method."""
    self.mock.has_access.return_value = True
    expected_items = {1: [], 2: [], 3: []}

    for job_num, job_suffix in enumerate(string.ascii_lowercase):
      job_name = "test_job_" + job_suffix
      job = self._create_job(job_name, 'APP_NAME = launcher.py\n')
      expected_items[(job_num // 10) + 1].append(job.key.id())

    resp = self.app.post_json('/', {'page': 1})
    self.assertListEqual(expected_items[1],
                         [item['id'] for item in resp.json['items']])

    resp = self.app.post_json('/', {'page': 2})
    self.assertListEqual(expected_items[2],
                         [item['id'] for item in resp.json['items']])

    resp = self.app.post_json('/', {'page': 3})
    self.assertListEqual(expected_items[3],
                         [item['id'] for item in resp.json['items']])

    resp = self.app.post_json('/', {'page': 4})
    self.assertListEqual([], [item['id'] for item in resp.json['items']])

  def test_fuzzers_result(self):
    """Test fuzzers result obtained in post method."""
    self.mock.has_access.return_value = True

    job = self._create_job('test_job', 'APP_NAME = launcher.py\n')
    fuzzer = data_types.Fuzzer()
    fuzzer.name = 'fuzzer'
    fuzzer.jobs = ['test_job']
    fuzzer.put()

    resp = self.app.post_json('/', {'page': 1})
    self.assertListEqual([job.key.id()],
                         [item['id'] for item in resp.json['items']])
    self.assertIn('fuzzer', resp.json['items'][0]['fuzzers'])


@test_utils.with_cloud_emulators('datastore')
class JobsSearchTest(unittest.TestCase):
  """Jobs search tests."""

  def setUp(self):
    test_helpers.patch(self, [
        'libs.access.has_access',
        'libs.access.get_access',
        'libs.helpers.get_user_email',
        'libs.gcs.prepare_blob_upload',
    ])
    self.mock.prepare_blob_upload.return_value = (
        collections.namedtuple('GcsUpload', [])())
    flaskapp = flask.Flask('testflask')
    flaskapp.add_url_rule('/', view_func=jobs.JsonHandler.as_view('/'))
    self.app = webtest.TestApp(flaskapp)

  def _create_job(self,
                  name,
                  environment_string,
                  description='',
                  platform='LINUX',
                  templates=None,
                  base_os_version=None):
    """Create a test job."""
    job = data_types.Job()
    job.name = name
    if environment_string.strip():
      job.environment_string = environment_string
    job.platform = platform
    job.descripton = description
    if templates:
      job.templates = templates
    if base_os_version is not None:
      job.base_os_version = base_os_version
    job.put()

    return job

  def _create_fuzzer(self, name, job_names):
    """Create a test fuzzer."""
    fuzzer = data_types.Fuzzer()
    fuzzer.name = name
    fuzzer.jobs = job_names
    fuzzer.put()
    return fuzzer

  def test_post(self):
    """Test post method."""
    self.mock.has_access.return_value = True

    job_asan = self._create_job('test_job_asan', 'PROJECT_NAME = proj_1\n')
    job_ubsan = self._create_job('test_job_ubsan', 'PROJECT_NAME = proj_2\n')

    resp = self.app.post_json('/', {'q': "asan"})
    self.assertListEqual([job_asan.key.id()],
                         [item['id'] for item in resp.json['items']])

    resp = self.app.post_json('/', {'q': "ubsan"})
    self.assertListEqual([job_ubsan.key.id()],
                         [item['id'] for item in resp.json['items']])

    resp = self.app.post_json('/', {'q': "testing"})
    self.assertListEqual([], [item['id'] for item in resp.json['items']])

    resp = self.app.post_json('/', {'q': "test"})
    self.assertListEqual(
        [job_asan.key.id(), job_ubsan.key.id()],
        [item['id'] for item in resp.json['items']])

    resp = self.app.post_json('/', {'q': "1"})
    self.assertListEqual([job_asan.key.id()],
                         [item['id'] for item in resp.json['items']])

    resp = self.app.post_json('/', {'q': "2"})
    self.assertListEqual([job_ubsan.key.id()],
                         [item['id'] for item in resp.json['items']])

    resp = self.app.post_json('/', {'q': "proj"})
    self.assertListEqual(
        [job_asan.key.id(), job_ubsan.key.id()],
        [item['id'] for item in resp.json['items']])

  def test_filter_by_platform(self):
    """Test single, multi-select, subqueue, and keyword platform filters."""
    self.mock.has_access.return_value = True

    job_android = self._create_job(
        'job_a_android', 'PROJECT_NAME = android\n', platform='ANDROID')
    job_pixel7 = self._create_job(
        'job_b_pixel7', 'PROJECT_NAME = android\n', platform='ANDROID:PIXEL7')
    job_auto = self._create_job(
        'job_c_auto', 'PROJECT_NAME = android\n', platform='ANDROID_AUTO')
    self._create_job(
        'job_d_linux', 'PROJECT_NAME = chromium\n', platform='LINUX')

    resp = self.app.post_json('/', {'platform': 'android'})
    self.assertListEqual([job_android.key.id()],
                         [item['id'] for item in resp.json['items']])

    resp = self.app.post_json('/', {
        'platform': 'ANDROID,ANDROID:PIXEL7,ANDROID_AUTO',
    })
    self.assertListEqual(
        [job_android.key.id(),
         job_pixel7.key.id(),
         job_auto.key.id()], [item['id'] for item in resp.json['items']])

    resp = self.app.post_json('/', {'q': 'platform:android:pixel7'})
    self.assertListEqual([job_pixel7.key.id()],
                         [item['id'] for item in resp.json['items']])

  def test_filter_by_project_template_and_base_os(self):
    """Test project, template, and base_os_version multi-select filters."""
    self.mock.has_access.return_value = True

    job_1 = self._create_job(
        'job_1',
        'PROJECT_NAME = proj_a\n',
        platform='LINUX',
        templates=['libfuzzer', 'asan'],
        base_os_version='ubuntu-20-04')
    job_2 = self._create_job(
        'job_2',
        'PROJECT_NAME = proj_b\n',
        platform='ANDROID',
        templates=['afl', 'hwasan'],
        base_os_version='ubuntu-24-04')
    job_3 = self._create_job(
        'job_3',
        'PROJECT_NAME = proj_c\n',
        platform='LINUX',
        templates=['libfuzzer', 'msan'])

    resp = self.app.post_json('/', {'project': 'proj_a,proj_c'})
    self.assertListEqual([job_1.key.id(), job_3.key.id()],
                         [item['id'] for item in resp.json['items']])

    resp = self.app.post_json('/', {'template': 'afl,msan'})
    self.assertListEqual([job_2.key.id(), job_3.key.id()],
                         [item['id'] for item in resp.json['items']])

    resp = self.app.post_json('/', {
        'base_os_version': 'ubuntu-20-04,ubuntu-24-04',
    })
    self.assertListEqual([job_1.key.id(), job_2.key.id()],
                         [item['id'] for item in resp.json['items']])

    resp = self.app.post_json('/', {'q': 'template:libfuzzer project:proj_a'})
    self.assertListEqual([job_1.key.id()],
                         [item['id'] for item in resp.json['items']])

  def test_filter_by_fuzzer_and_pagination(self):
    """Test fuzzer filter with multi-select, platform combo, and pagination."""
    self.mock.has_access.return_value = True

    android_jobs = []
    for idx in range(12):
      android_jobs.append(
          self._create_job(
              f'job_android_{idx:02d}',
              'PROJECT_NAME = android\n',
              platform='ANDROID'))
    linux_job = self._create_job(
        'job_linux_00', 'PROJECT_NAME = chromium\n', platform='LINUX')

    self._create_fuzzer('fuzzer_a', [j.name for j in android_jobs])
    self._create_fuzzer('fuzzer_b', [linux_job.name])

    resp = self.app.post_json('/', {'fuzzer': 'fuzzer_a', 'page': 1})
    self.assertEqual(12, resp.json['totalItems'])
    self.assertEqual(2, resp.json['totalPages'])
    self.assertFalse(resp.json['hasMore'])
    self.assertListEqual([j.key.id() for j in android_jobs[:10]],
                         [item['id'] for item in resp.json['items']])

    resp = self.app.post_json('/', {'fuzzer': 'fuzzer_a', 'page': 2})
    self.assertListEqual([j.key.id() for j in android_jobs[10:]],
                         [item['id'] for item in resp.json['items']])

    resp = self.app.post_json('/', {
        'fuzzer': 'fuzzer_a,fuzzer_b',
        'platform': 'LINUX',
    })
    self.assertListEqual([linux_job.key.id()],
                         [item['id'] for item in resp.json['items']])

    resp = self.app.post_json('/', {'fuzzer': 'nonexistent_fuzzer'})
    self.assertListEqual([], resp.json['items'])
    self.assertEqual(0, resp.json['totalItems'])

  def test_combined_filters_contradictions_and_post_filter_fallback(self):
    """Test AND across filters, contradictions, and post-filter fallback."""
    self.mock.has_access.return_value = True

    job_match = self._create_job(
        'alpha_hwasan',
        'PROJECT_NAME = android\n',
        platform='ANDROID',
        templates=['libfuzzer'],
        base_os_version='ubuntu-24-04')
    self._create_job(
        'beta_asan',
        'PROJECT_NAME = chromium\n',
        platform='LINUX',
        templates=['afl'],
        base_os_version='ubuntu-20-04')

    resp = self.app.post_json(
        '/', {
            'platform': 'ANDROID,LINUX',
            'project': 'android',
            'template': 'libfuzzer,afl',
            'base_os_version': 'ubuntu-24-04',
            'q': 'hwasan',
        })
    self.assertListEqual([job_match.key.id()],
                         [item['id'] for item in resp.json['items']])

    # Contradictory param and keyword values return empty immediately.
    resp = self.app.post_json('/', {
        'platform': 'ANDROID',
        'q': 'platform:LINUX',
    })
    self.assertListEqual([], resp.json['items'])

    # Force post-filter fallback when union budget is exceeded.
    with mock.patch.object(jobs, 'MAX_UNION_SUBQUERIES', 2):
      resp = self.app.post_json(
          '/', {
              'platform': 'ANDROID,LINUX',
              'project': 'android,chromium',
              'template': 'libfuzzer,afl',
              'base_os_version': 'ubuntu-24-04,ubuntu-20-04',
          })
      self.assertEqual(2, len(resp.json['items']))

  def test_get_filter_platforms_includes_subqueues(self):
    """Test platform filter list includes subqueue platforms from Datastore."""
    self._create_job(
        'job_pixel7', 'PROJECT_NAME = android\n', platform='ANDROID:PIXEL7')
    self._create_job(
        'job_pixel8', 'PROJECT_NAME = android\n', platform='ANDROID_X86:PIXEL8')

    platforms = {
        p['name']: p['display_name'] for p in jobs.get_filter_platforms()
    }
    self.assertEqual('Android', platforms['ANDROID'])
    self.assertEqual('Android: PIXEL7', platforms['ANDROID:PIXEL7'])
    self.assertEqual('Android (x86): PIXEL8', platforms['ANDROID_X86:PIXEL8'])

  def test_get_handler_populates_filter_options_and_applies_params(self):
    """Test GET /jobs populates all 5 filter option lists and filters items."""
    self.mock.has_access.return_value = True
    data_types.JobTemplate(
        name='libfuzzer', environment_string='FOO = 1\n').put()
    job_android = self._create_job(
        'job_android_pixel7',
        'PROJECT_NAME = android\n',
        platform='ANDROID:PIXEL7',
        templates=['libfuzzer'],
        base_os_version='ubuntu-24-04')
    self._create_job('job_linux', 'PROJECT_NAME = chromium\n', platform='LINUX')
    self._create_fuzzer('libFuzzer', [job_android.name])

    flaskapp = flask.Flask('testflask_get')
    flaskapp.add_url_rule('/jobs', view_func=jobs.Handler.as_view('/jobs'))
    get_app = webtest.TestApp(flaskapp)

    rendered = {}

    def fake_render(_, template, values, status=200):
      rendered['template'] = template
      rendered['values'] = values
      rendered['status'] = status
      return 'ok'

    with (
        mock.patch.object(jobs.Handler, 'render', fake_render),
        mock.patch(
            'clusterfuzz._internal.google_cloud_utils.storage.blobs_bucket',
            return_value='test-bucket'),
        mock.patch(
            'libs.gcs.prepare_upload',
            return_value=mock.MagicMock(_asdict=lambda: {})),
        mock.patch('libs.form.generate_csrf_token', return_value='tok'),
    ):
      resp = get_app.get('/jobs?platform=ANDROID:PIXEL7&fuzzer=libFuzzer')

    self.assertEqual(200, resp.status_int)
    self.assertEqual('jobs.html', rendered['template'])
    values = rendered['values']
    self.assertListEqual([job_android.key.id()],
                         [item['id'] for item in values['result']['items']])
    fv = values['fieldValues']
    self.assertIn('ANDROID:PIXEL7', [p['name'] for p in fv['platforms']])
    self.assertEqual(['android', 'chromium'], fv['projects'])
    self.assertEqual(['libfuzzer'], fv['templates'])
    self.assertEqual(['ubuntu-24-04'], fv['base_os_versions'])
    self.assertEqual(['libFuzzer'], fv['fuzzers'])


class JobsFilterHelpersTest(unittest.TestCase):
  """Pure unit tests for jobs filter parsing and formatting helpers."""

  def test_parse_multi_value(self):
    """Test parsing comma-separated strings and sequences."""
    # pylint: disable=protected-access
    self.assertEqual([], jobs._parse_multi_value(None))
    self.assertEqual([], jobs._parse_multi_value(' , , '))
    self.assertEqual(['ANDROID', 'ANDROID_AUTO'],
                     jobs._parse_multi_value(
                         'android, ANDROID_AUTO, android', uppercase=True))
    self.assertEqual(['a', 'b', 'c'], jobs._parse_multi_value(['a,b', 'c',
                                                               'a']))

  def test_extract_filters(self):
    """Test extracting top-level params and keyword field filters."""
    # pylint: disable=protected-access
    keywords, field_filters, fuzzers = jobs._extract_filters({
        'q': 'hwasan platform:android,android:pixel7 fuzzer:libFuzzer',
        'project': 'android',
        'template': 'libfuzzer,afl',
    })
    self.assertEqual(['hwasan'], keywords)
    self.assertEqual(['ANDROID', 'ANDROID:PIXEL7'], field_filters['platform'])
    self.assertEqual(['android'], field_filters['project'])
    self.assertEqual(['libfuzzer', 'afl'], field_filters['templates'])
    self.assertIsNone(field_filters['base_os_version'])
    self.assertEqual(['libFuzzer'], fuzzers)

  def test_format_platform_display_name(self):
    """Test formatting base platforms and subqueues."""
    # pylint: disable=protected-access
    self.assertEqual('Android', jobs._format_platform_display_name('ANDROID'))
    self.assertEqual('Android: PIXEL6',
                     jobs._format_platform_display_name('ANDROID:PIXEL6'))
    self.assertEqual('Android (x86): PIXEL8',
                     jobs._format_platform_display_name('ANDROID_X86:PIXEL8'))
    self.assertEqual('CUSTOM_OS',
                     jobs._format_platform_display_name('CUSTOM_OS'))


@test_utils.with_cloud_emulators('datastore')
class JobsUpdateTest(unittest.TestCase):
  """Job update tests."""

  def setUp(self):
    test_helpers.patch(self, [
        'libs.auth.get_current_user',
        'libs.access.has_access',
        'libs.access.get_access',
        'libs.gcs.prepare_blob_upload',
        'clusterfuzz._internal.fuzzing.fuzzer_selection.update_mappings_for_job',
    ])
    self.mock.get_current_user().email = 'test@user.com'
    self.mock.prepare_blob_upload.return_value = (
        collections.namedtuple('GcsUpload', [])())
    flaskapp = flask.Flask('testflask')
    flaskapp.add_url_rule('/', view_func=jobs.UpdateJob.as_view('/'))
    flaskapp.add_url_rule(
        '/template', view_func=jobs.UpdateJobTemplate.as_view('/template'))
    self.app = webtest.TestApp(flaskapp)

  def _create_job(self,
                  name,
                  environment_string,
                  description='',
                  platform='LINUX'):
    """Create a test job."""
    job = data_types.Job()
    job.name = name
    if environment_string.strip():
      job.environment_string = environment_string
    job.platform = platform
    job.descripton = description
    job.put()

    return job

  def test_post(self):
    """Test post method."""
    self.mock.has_access.return_value = True
    job = self._create_job('test_job', 'PROJECT_NAME = proj\n')
    resp = self.app.post(
        '/', {
            'csrf_token': form.generate_csrf_token(),
            'name': job.name,
            'desciption': job.description,
            'platform': job.platform,
            'fuzzers': ['test_fuzzer']
        },
        expect_errors=True)
    self.assertEqual(200, resp.status_int)
    self.mock.update_mappings_for_job.assert_called_with(
        mock.ANY, ['test_fuzzer'])

  def test_post_empty_fuzzers(self):
    """Test post method with no fuzzers provided."""
    self.mock.has_access.return_value = True
    job = self._create_job('test_job', 'PROJECT_NAME = proj\n')

    resp = self.app.post(
        '/', {
            'csrf_token': form.generate_csrf_token(),
            'name': job.name,
            'desciption': job.description,
            'platform': job.platform,
            'fuzzers': ''
        },
        expect_errors=True)

    self.assertEqual(200, resp.status_int)
    self.mock.update_mappings_for_job.assert_called_with(mock.ANY, [])

  def test_timeout_reserve_validation(self):
    """Test save-time validation for timeout reserve on jobs and templates."""
    self.mock.has_access.return_value = True
    data_types.JobTemplate(
        name='libfuzzer', environment_string='TEST_TIMEOUT = 65\n').put()

    def post_job(name, env, templates=''):
      return self.app.post(
          '/', {
              'csrf_token': form.generate_csrf_token(),
              'name': name,
              'platform': 'LINUX',
              'templates': templates,
              'environment_string': env,
          },
          expect_errors=True).status_int

    def post_template(name, env):
      return self.app.post(
          '/template', {
              'csrf_token': form.generate_csrf_token(),
              'name': name,
              'environment_string': env,
          },
          expect_errors=True).status_int

    for bad_env in (
        'TEST_TIMEOUT_RESERVE_FOR_STARTUP_AND_REPORTING = 65\n',
        'TEST_TIMEOUT_RESERVE_FOR_STARTUP_AND_REPORTING = -1\n',
        'TEST_TIMEOUT_RESERVE_FOR_STARTUP_AND_REPORTING = 25s\n',
    ):
      self.assertEqual(400, post_job('libfuzzer_job', bad_env, 'libfuzzer'))

    self.assertEqual(
        200,
        post_job(
            'libfuzzer_job', 'TEST_TIMEOUT = 85\n'
            'TEST_TIMEOUT_RESERVE_FOR_STARTUP_AND_REPORTING = 25\n',
            'libfuzzer'))
    self.assertEqual(
        400,
        post_template(
            'bad_template', 'TEST_TIMEOUT = 65\n'
            'TEST_TIMEOUT_RESERVE_FOR_STARTUP_AND_REPORTING = 65\n'))

    # Clearing the reserve override with None is allowed; TEST_TIMEOUT = None
    # is allowed on a standalone template but rejected on a resolved job.
    self.assertEqual(
        200,
        post_template(
            'reserve_template', 'TEST_TIMEOUT = None\n'
            'TEST_TIMEOUT_RESERVE_FOR_STARTUP_AND_REPORTING = 25\n'))
    self.assertEqual(
        200,
        post_job('clear_reserve_job',
                 'TEST_TIMEOUT_RESERVE_FOR_STARTUP_AND_REPORTING = None\n',
                 'reserve_template'))
    self.assertEqual(
        400,
        post_job(
            'none_timeout_job', 'TEST_TIMEOUT = None\n'
            'TEST_TIMEOUT_RESERVE_FOR_STARTUP_AND_REPORTING = 5\n'))

    # Template edits reject breaking dependent jobs without deadlocking on
    # pre-existing invalid jobs persisted outside the UI.
    self.assertEqual(
        200,
        post_job('inherited_timeout_job',
                 'TEST_TIMEOUT_RESERVE_FOR_STARTUP_AND_REPORTING = 25\n',
                 'libfuzzer'))
    data_types.Job(
        name='preexisting_bad_job',
        platform='LINUX',
        templates=['libfuzzer'],
        environment_string=(
            'TEST_TIMEOUT = 10\n'
            'TEST_TIMEOUT_RESERVE_FOR_STARTUP_AND_REPORTING = 25\n')).put()

    self.assertEqual(200,
                     post_template('libfuzzer', 'TEST_TIMEOUT = 65\nFOO = 1\n'))
    self.assertEqual(400, post_template('libfuzzer', 'TEST_TIMEOUT = 25\n'))
    self.assertEqual(200, post_template('libfuzzer', 'TEST_TIMEOUT = 30\n'))
