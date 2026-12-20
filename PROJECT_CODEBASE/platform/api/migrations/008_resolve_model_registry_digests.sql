-- Migration 008: Resolve placeholder artifact URIs and zero digests on model_versions (Task 6).
UPDATE model_versions
SET
    training_manifest_uri = 'local://contracts/registries/failure_catalogue_v2.json',
    artifact_uri = 'local://platform/ranking/generalized_engine.py',
    artifact_sha256 = '2471c71c61eac3e03bc9efb0d7e32d72e33324ae885d24616d927da38407b81a'
WHERE model_version_id = 'generalized_rules_v2'
  AND (artifact_sha256 = repeat('0', 64) OR artifact_uri LIKE 'builtin://%');
