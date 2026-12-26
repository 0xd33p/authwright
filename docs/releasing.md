# Releasing

`.github/workflows/release.yml` publishes authwright with [trusted publishing](https://docs.pypi.org/trusted-publishers/), so no API token is stored anywhere.

## Set up once

1. On PyPI and TestPyPI, add a trusted publisher for the project `authwright`: repository `0xd33p/authwright`, workflow `release.yml`, environment `pypi` on PyPI and `testpypi` on TestPyPI
2. In the repository, open **Settings → Environments** and create both environments
3. On `pypi`, add a **required reviewer**, and limit deployment to tags that match `v*`. If you are the only maintainer, leave **Prevent self-review** off

The workflow refuses to publish to PyPI while `pypi` has no required reviewer.

## Trial on TestPyPI

Open **Actions → Release → Run workflow**, or run:

```bash
gh workflow run release.yml
```

A version can be uploaded only once. A later trial of the same version succeeds without uploading anything.

## Release

1. In a pull request, set `version` in `pyproject.toml`, run `uv lock`, and date the entry in `CHANGELOG.md`
2. After it is merged, tag that commit on `main`:

```bash
git switch main && git pull
```

```bash
git tag v0.1.0a3 && git push origin v0.1.0a3
```

3. The workflow runs the tests, builds and publishes to TestPyPI
4. Approve the `pypi` deployment on the run's page. **A version on PyPI cannot be replaced.**

Use the tag of the version you are releasing. The workflow fails if the tag and the version differ, or if the tagged commit is not on `main`.
