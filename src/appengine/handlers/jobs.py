# Copyright 2020 Google LLC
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
"""Manage job types."""

import heapq

from flask import request
from google.cloud import ndb

from clusterfuzz._internal.base import tasks
from clusterfuzz._internal.config import local_config
from clusterfuzz._internal.datastore import data_handler
from clusterfuzz._internal.datastore import data_types
from clusterfuzz._internal.datastore import ndb_utils
from clusterfuzz._internal.datastore import search_tokenizer
from clusterfuzz._internal.fuzzing import fuzzer_selection
from clusterfuzz._internal.google_cloud_utils import blobs
from clusterfuzz._internal.google_cloud_utils import storage
from clusterfuzz._internal.system import environment
from handlers import base_handler
from libs import filters
from libs import form
from libs import gcs
from libs import handler
from libs import helpers
from libs.query import datastore_query

PAGE_SIZE = 10
MORE_LIMIT = 50 - PAGE_SIZE  # exactly 5 pages
DEFAULT_TEST_TIMEOUT = 10  # Matches TEST_TIMEOUT in bot/env.yaml.
TIMEOUT_RESERVE_ENV_VAR = 'TEST_TIMEOUT_RESERVE_FOR_STARTUP_AND_REPORTING'
MAX_UNION_SUBQUERIES = 16
MAX_IN_QUERY_SIZE = 30

# Tuple of (param_key, Job model property name, normalize to uppercase).
JOB_PROPERTY_FILTERS = (
    ('platform', 'platform', True),
    ('project', 'project', False),
    ('template', 'templates', False),
    ('base_os_version', 'base_os_version', False),
)


def _validate_timeout_reserve_environment(env, default_test_timeout=None):
  """Validate TEST_TIMEOUT_RESERVE_FOR_STARTUP_AND_REPORTING against
  TEST_TIMEOUT."""
  if TIMEOUT_RESERVE_ENV_VAR not in env:
    return

  try:
    timeout_reserve = environment.get_int(TIMEOUT_RESERVE_ENV_VAR, env=env)
  except ValueError as e:
    raise helpers.EarlyExitError(str(e), 400)

  if timeout_reserve is None:
    return

  if timeout_reserve < 0:
    raise helpers.EarlyExitError(
        f'{TIMEOUT_RESERVE_ENV_VAR} must be >= 0, got {timeout_reserve}.', 400)

  if 'TEST_TIMEOUT' in env:
    try:
      test_timeout = environment.get_int('TEST_TIMEOUT', env=env)
    except ValueError as e:
      raise helpers.EarlyExitError(str(e), 400)

    if test_timeout is None:
      if default_test_timeout is None:
        return
      raise helpers.EarlyExitError('TEST_TIMEOUT must be > 0, got None.', 400)
  else:
    if default_test_timeout is None:
      return
    test_timeout = default_test_timeout

  if test_timeout <= 0:
    raise helpers.EarlyExitError(
        f'TEST_TIMEOUT must be > 0, got {test_timeout}.', 400)

  if timeout_reserve >= test_timeout:
    raise helpers.EarlyExitError(
        f'{TIMEOUT_RESERVE_ENV_VAR} ({timeout_reserve}) must be < '
        f'TEST_TIMEOUT ({test_timeout}).', 400)


def _merge_job_environment(job, template_envs):
  """Compute a job's effective environment using |template_envs|."""
  merged_env = {}
  for name in job.templates:
    merged_env.update(template_envs.get(name, {}))
  merged_env.update(
      environment.parse_environment_definition(job.environment_string))
  return merged_env


def _validate_template_timeout_reserve(template_name, template_env,
                                       old_template_env):
  """Validate timeout reserve for a template and all jobs referencing it."""
  _validate_timeout_reserve_environment(template_env)

  keys = ('TEST_TIMEOUT', TIMEOUT_RESERVE_ENV_VAR)
  if all(old_template_env.get(k) == template_env.get(k) for k in keys):
    return

  template_envs = None
  old_template_envs = None
  for job in ndb_utils.get_all_from_query(
      data_types.Job.query(data_types.Job.templates == template_name)):
    if template_envs is None:
      old_template_envs = {
          t.name: environment.parse_environment_definition(t.environment_string)
          for t in ndb_utils.get_all_from_query(data_types.JobTemplate.query())
      }
      old_template_envs[template_name] = old_template_env
      template_envs = {**old_template_envs, template_name: template_env}

    try:
      _validate_timeout_reserve_environment(
          _merge_job_environment(job, template_envs),
          default_test_timeout=DEFAULT_TEST_TIMEOUT)
    except helpers.EarlyExitError as e:
      # Do not let a pre-existing invalid job block template edits.
      try:
        _validate_timeout_reserve_environment(
            _merge_job_environment(job, old_template_envs),
            default_test_timeout=DEFAULT_TEST_TIMEOUT)
      except helpers.EarlyExitError:
        continue
      raise helpers.EarlyExitError(
          f'Invalid configuration for job {job.name}: {e}', 400)


def get_queues():
  """Return list of task queues."""
  queues = []
  for name, display_name in tasks.TASK_QUEUE_DISPLAY_NAMES.items():
    queue = {
        'name': name,
        'display_name': display_name,
    }
    queues.append(queue)

  queues.sort(key=lambda q: q['display_name'])
  return queues


def _format_platform_display_name(platform):
  """Return a human-readable display name for a platform or subqueue."""
  if platform in tasks.TASK_QUEUE_DISPLAY_NAMES:
    return tasks.TASK_QUEUE_DISPLAY_NAMES[platform]

  if tasks.SUBQUEUE_IDENTIFIER in platform:
    base_platform, subqueue = platform.split(tasks.SUBQUEUE_IDENTIFIER, 1)
    base_display = tasks.TASK_QUEUE_DISPLAY_NAMES.get(base_platform,
                                                      base_platform)
    return f'{base_display}: {subqueue}'

  return platform


def get_filter_platforms():
  """Return list of all platforms (including subqueues) for filtering."""
  platform_names = set(tasks.TASK_QUEUE_DISPLAY_NAMES.keys())
  for job in data_types.Job.query(
      projection=[data_types.Job.platform], distinct=True):
    if job.platform:
      platform_names.add(job.platform)

  platforms = [{
      'name': name,
      'display_name': _format_platform_display_name(name),
  } for name in platform_names]
  platforms.sort(key=lambda p: p['display_name'].lower())
  return platforms


def _parse_multi_value(raw_value, uppercase=False):
  """Parse a comma-separated string or sequence into unique stripped values."""
  if not raw_value:
    return []

  if isinstance(raw_value, str):
    parts = raw_value.split(',')
  elif isinstance(raw_value, (list, tuple, set)):
    parts = []
    for item in raw_value:
      if item is not None:
        parts.extend(str(item).split(','))
  else:
    parts = str(raw_value).split(',')

  values = []
  seen = set()
  for part in parts:
    val = part.strip()
    if not val:
      continue
    if uppercase:
      val = val.upper()
    if val not in seen:
      seen.add(val)
      values.append(val)
  return values


def _combine_filter_values(param_values, keyword_values):
  """Combine top-level param values and keyword-extracted values with AND."""
  if param_values and keyword_values:
    keyword_set = set(keyword_values)
    return [v for v in param_values if v in keyword_set]
  if param_values:
    return param_values
  if keyword_values:
    return keyword_values
  return None


def _extract_filters(params):
  """Extract keyword tokens, Job property filters, and fuzzer filter values."""
  keyword_query = params.get('q') or ''
  if not isinstance(keyword_query, str):
    keyword_query = str(keyword_query)

  field_filters = {}
  for param_key, model_field, uppercase in JOB_PROPERTY_FILTERS:
    keyword_query, raw_kw = filters.extract_keyword_field(
        keyword_query, param_key)
    param_vals = _parse_multi_value(params.get(param_key), uppercase=uppercase)
    kw_vals = _parse_multi_value(raw_kw, uppercase=uppercase)
    field_filters[model_field] = _combine_filter_values(param_vals, kw_vals)

  keyword_query, raw_fuzzer_kw = filters.extract_keyword_field(
      keyword_query, 'fuzzer')
  fuzzer_param_vals = _parse_multi_value(params.get('fuzzer'))
  fuzzer_kw_vals = _parse_multi_value(raw_fuzzer_kw)
  fuzzer_values = _combine_filter_values(fuzzer_param_vals, fuzzer_kw_vals)

  keywords = []
  for token in keyword_query.split(' '):
    prepared = search_tokenizer.prepare_search_keyword(token)
    if prepared:
      keywords.append(prepared)

  return keywords, field_filters, fuzzer_values


def _get_fuzzer_job_names(fuzzer_names):
  """Return the set of job names associated with any of |fuzzer_names|."""
  allowed_job_names = set()
  for i in range(0, len(fuzzer_names), MAX_IN_QUERY_SIZE):
    chunk = fuzzer_names[i:i + MAX_IN_QUERY_SIZE]
    fuzzer_query = data_types.Fuzzer.query(data_types.Fuzzer.name.IN(chunk))
    for fuzzer in ndb_utils.get_all_from_query(fuzzer_query):
      if fuzzer.jobs:
        allowed_job_names.update(fuzzer.jobs)
  return allowed_job_names


def _matches_post_filters(job, post_filters):
  """Return True if |job| satisfies all in-memory |post_filters|."""
  for field, allowed_values in post_filters:
    if field == 'templates':
      if not any(t in allowed_values for t in (job.templates or ())):
        return False
    elif getattr(job, field) not in allowed_values:
      return False
  return True


def _fetch_filtered_page(query,
                         page,
                         page_size,
                         more_limit,
                         allowed_job_names=None,
                         post_filters=None):
  """Stream sorted Datastore queries with in-memory filtering and pagination."""
  page = max(page, 1)
  offset = (page - 1) * page_size
  max_total_count = offset + page_size + more_limit

  # pylint: disable=protected-access
  flat_queries = query.key_query.flatten()
  projection = None if post_filters else ['name']
  iterators = [
      q.to_datastore_query().iter(projection=projection) for q in flat_queries
  ]
  merged = heapq.merge(
      *iterators, key=lambda item: (item.name or '', item.key.id()))

  seen_ids = set()
  matched = []
  for item in merged:
    item_id = item.key.id()
    if item_id in seen_ids:
      continue
    seen_ids.add(item_id)

    if allowed_job_names is not None and item.name not in allowed_job_names:
      continue
    if post_filters and not _matches_post_filters(item, post_filters):
      continue

    matched.append(item)
    if len(matched) > max_total_count:
      break

  has_more = len(matched) > max_total_count
  total_items = min(len(matched), max_total_count)
  total_pages = total_items // page_size
  if (total_items % page_size) > 0:
    total_pages += 1

  page_slice = matched[offset:offset + page_size]
  if projection is not None and page_slice:
    items = [
        item for item in ndb.get_multi([m.key for m in page_slice]) if item
    ]
  else:
    items = page_slice

  return items, total_pages, total_items, has_more


def _job_to_dict(job, fuzzers=None):
  """Return a dict of job items along with associated fuzzers."""
  result = job.to_dict()
  result['id'] = job.key.id()
  # Adding all associated fuzzers with each job.
  if fuzzers is None:
    fuzzers = data_types.Fuzzer.query()
  result['fuzzers'] = [
      fuzzer.name for fuzzer in fuzzers if job.name in fuzzer.jobs
  ]
  return result


def get_results():
  """Get results for the jobs page."""
  params = dict(request.iterparams())
  page = helpers.cast(request.get('page', 1), int, "'page' is not an int.")
  keywords, field_filters, fuzzer_values = _extract_filters(params)

  # Any empty list means contradictory top-level + keyword filters.
  has_empty_filter = (
      fuzzer_values == [] or
      any(values == [] for values in field_filters.values()))
  allowed_job_names = None
  if not has_empty_filter and fuzzer_values is not None:
    allowed_job_names = _get_fuzzer_job_names(fuzzer_values)
    if not allowed_job_names:
      has_empty_filter = True

  if has_empty_filter:
    items, total_pages, total_items, has_more = [], 0, 0, False
  else:
    # Return jobs sorted alphabetically by name
    query = datastore_query.Query(data_types.Job)
    query.order('name', is_desc=False)

    for keyword in keywords:
      query.filter('keywords', keyword)

    multi_value_filters = []
    for field, values in field_filters.items():
      if values is None:
        continue
      if len(values) == 1:
        query.filter(field, values[0])
      else:
        multi_value_filters.append((field, values))

    multi_value_filters.sort(key=lambda pair: len(pair[1]))
    branch_count = 1
    post_filters = []
    for field, values in multi_value_filters:
      if branch_count * len(values) <= MAX_UNION_SUBQUERIES:
        query.filter_in(field, values)
        branch_count *= len(values)
      else:
        post_filters.append((field, set(values)))

    if allowed_job_names is None and not post_filters:
      items, total_pages, total_items, has_more = query.fetch_page(
          page=page,
          page_size=PAGE_SIZE,
          projection=None,
          more_limit=MORE_LIMIT)
    else:
      items, total_pages, total_items, has_more = _fetch_filtered_page(
          query,
          page=page,
          page_size=PAGE_SIZE,
          more_limit=MORE_LIMIT,
          allowed_job_names=allowed_job_names,
          post_filters=post_filters)

  helpers.log('Jobs', helpers.VIEW_OPERATION)
  all_fuzzers = list(data_types.Fuzzer.query()) if items else []

  result = {
      'hasMore': has_more,
      'items': [_job_to_dict(item, fuzzers=all_fuzzers) for item in items],
      'page': page,
      'pageSize': PAGE_SIZE,
      'totalItems': total_items,
      'totalPages': total_pages,
  }
  return result, params


class Handler(base_handler.Handler):
  """View job handler."""

  @handler.get(handler.HTML)
  @handler.oauth
  @handler.check_user_access(need_privileged_access=True)
  def get(self):
    """Handle a get request."""
    templates = list(data_types.JobTemplate.query().order(
        data_types.JobTemplate.name))
    queues = get_queues()
    platforms = get_filter_platforms()
    projects = sorted({
        job.project for job in data_types.Job.query(
            projection=[data_types.Job.project], distinct=True) if job.project
    })
    base_os_versions = sorted({
        job.base_os_version
        for job in data_types.Job.query(
            projection=[data_types.Job.base_os_version], distinct=True)
        if job.base_os_version
    })
    template_names = [t.name for t in templates if t.name]
    fuzzers = sorted(
        fuzzer.name
        for fuzzer in data_types.Fuzzer.query(projection=['name'])
        if fuzzer.name)
    result, params = get_results()

    bucket = local_config.ProjectConfig().get('custom_builds.bucket')
    if not bucket:
      bucket = storage.blobs_bucket()
    upload_info = gcs.prepare_upload(bucket,
                                     blobs.generate_new_blob_name())._asdict()

    return self.render(
        'jobs.html',
        values={
            'result': result,
            'templates': templates,
            'fieldValues': {
                'base_os_versions': base_os_versions,
                'csrf_token': form.generate_csrf_token(),
                'fuzzers': fuzzers,
                'platforms': platforms,
                'projects': projects,
                'queues': queues,
                'templates': template_names,
                'update_job_url': '/update-job',
                'update_job_template_url': '/update-job-template',
                'upload_info': upload_info,
            },
            'params': params,
        })


class UpdateJob(base_handler.GcsUploadHandler):
  """Update job handler."""

  @handler.post(handler.FORM, handler.HTML)
  @handler.check_user_access(need_privileged_access=True)
  @handler.require_csrf_token
  def post(self):
    """Handle a post request."""
    name = request.form.get('name')
    if not name:
      raise helpers.EarlyExitError('Please give this job a name!', 400)

    if not data_types.Job.VALID_NAME_REGEX.match(name):
      raise helpers.EarlyExitError(
          'Job name can only contain letters, numbers, dashes and underscores.',
          400)

    fuzzers_string = request.form.get('fuzzers')
    fuzzers = fuzzers_string.split(',') if fuzzers_string else []
    templates = request.form.get('templates', '').splitlines()
    for template in templates:
      if not data_types.JobTemplate.query(
          data_types.JobTemplate.name == template).get():
        raise helpers.EarlyExitError('Invalid template name(s) specified.', 400)

    new_platform = request.form.get('platform')
    if not new_platform or new_platform == 'undefined':
      raise helpers.EarlyExitError('No platform provided for job.', 400)

    description = request.form.get('description', '')
    environment_string = request.form.get('environment_string', '')
    previous_custom_binary_revision = 0

    job = data_types.Job.query(data_types.Job.name == name).get()
    recreate_fuzzer_mappings = False
    if not job:
      job = data_types.Job()
    else:
      previous_custom_binary_revision = job.custom_binary_revision
      if previous_custom_binary_revision is None:
        previous_custom_binary_revision = 0
      if new_platform != job.platform:
        # The rare case of modifying a job's platform causes many problems with
        # task selection. If a job is leased from the old queue, the task will
        # be recreated in the correct queue at lease time. Fuzzer mappings must
        # be purged and recreated, since they depend on the job's platform.
        recreate_fuzzer_mappings = True

    job.name = name
    job.platform = new_platform
    job.description = description
    job.environment_string = environment_string
    job.templates = templates
    _validate_timeout_reserve_environment(
        job.get_environment(), default_test_timeout=DEFAULT_TEST_TIMEOUT)

    blob_info = self.get_upload()
    if blob_info:
      job.custom_binary_key = str(blob_info.key())
      job.custom_binary_filename = blob_info.filename
      job.custom_binary_revision = previous_custom_binary_revision + 1

    if job.custom_binary_key and 'CUSTOM_BINARY' not in job.environment_string:
      job.environment_string += '\nCUSTOM_BINARY = True'

    job.put()

    fuzzer_selection.update_mappings_for_job(job, fuzzers)
    if recreate_fuzzer_mappings:
      fuzzer_selection.update_platform_for_job(name, new_platform)

    # pylint: disable=unexpected-keyword-arg
    _ = data_handler.get_all_job_type_names(__memoize_force__=True)

    helpers.log('Job created %s' % name, helpers.MODIFY_OPERATION)
    template_values = {
        'title':
            'Success',
        'message': ('Job %s is successfully updated. '
                    'Redirecting back to jobs page...') % name,
        'redirect_url':
            '/jobs',
    }
    return self.render('message.html', template_values)


class UpdateJobTemplate(base_handler.Handler):
  """Update job template handler."""

  @handler.post(handler.FORM, handler.HTML)
  @handler.check_user_access(need_privileged_access=True)
  @handler.require_csrf_token
  def post(self):
    """Handle a post request."""
    name = request.form.get('name')
    if not name:
      raise helpers.EarlyExitError('Please give this template a name!', 400)

    if not data_types.Job.VALID_NAME_REGEX.match(name):
      raise helpers.EarlyExitError(
          'Template name can only contain letters, numbers, dashes and '
          'underscores.', 400)

    environment_string = request.form.get('environment_string')
    if not environment_string:
      raise helpers.EarlyExitError(
          'No environment string provided for job template.', 400)

    template = data_types.JobTemplate.query(
        data_types.JobTemplate.name == name).get()
    old_template_env = (
        environment.parse_environment_definition(template.environment_string)
        if template else {})
    _validate_template_timeout_reserve(
        name, environment.parse_environment_definition(environment_string),
        old_template_env)

    if not template:
      template = data_types.JobTemplate()

    template.name = name
    template.environment_string = environment_string
    template.put()

    helpers.log('Template created %s' % name, helpers.MODIFY_OPERATION)

    template_values = {
        'title':
            'Success',
        'message': ('Template %s is successfully updated. '
                    'Redirecting back to jobs page...') % name,
        'redirect_url':
            '/jobs',
    }
    return self.render('message.html', template_values)


class DeleteJobHandler(base_handler.Handler):
  """Delete job handler."""

  @handler.post(handler.JSON, handler.JSON)
  @handler.check_user_access(need_privileged_access=True)
  @handler.require_csrf_token
  def post(self):
    """Handle a post request."""
    key = helpers.get_integer_key(request)
    job = ndb.Key(data_types.Job, key).get()
    if not job:
      raise helpers.EarlyExitError('Job not found.', 400)

    # Delete from fuzzers' jobs' list.
    for fuzzer in ndb_utils.get_all_from_model(data_types.Fuzzer):
      if job.name in fuzzer.jobs:
        fuzzer.jobs.remove(job.name)
        fuzzer.put()

    # Delete associated fuzzer-job mapping(s).
    query = data_types.FuzzerJob.query()
    query = query.filter(data_types.FuzzerJob.job == job.name)
    for mapping in ndb_utils.get_all_from_query(query):
      mapping.key.delete()

    # Delete job.
    job.key.delete()

    helpers.log('Deleted job %s' % job.name, helpers.MODIFY_OPERATION)
    return self.redirect('/jobs')


class JsonHandler(base_handler.Handler):
  """Handler that gets the jobs when user clicks on next page."""

  @handler.post(handler.JSON, handler.JSON)
  @handler.check_user_access(need_privileged_access=True)
  def post(self):
    """Get and render the jobs in JSON."""
    result, _ = get_results()
    return self.render_json(result)


class GetEnvironmentHandler(base_handler.Handler):
  """Handler that gets the computed environment for a job."""

  @handler.get(handler.JSON)
  @handler.check_user_access(need_privileged_access=True)
  def get(self):
    """Get and render the computed environment in JSON."""
    name = request.args.get('name')
    if not name:
      raise helpers.EarlyExitError('No job name provided.', 400)

    job = data_types.Job.query(data_types.Job.name == name).get()
    if not job:
      raise helpers.EarlyExitError('Job not found.', 404)

    job_environment = job.get_environment()
    return self.render_json({'environment': job_environment})
