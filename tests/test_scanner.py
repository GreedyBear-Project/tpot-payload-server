"""Unit tests for scanner helper functions.

Tests ``derive_source_honeypot``, ``scan_payloads_by_range``, and
``_get_mime_type`` edge cases that are not covered through endpoint-level
integration tests.
"""

import os
import tempfile
import time
from pathlib import Path
from unittest.mock import patch

import magic

from app.scanner import (
    _compute_cached_metadata,
    _extract_metadata,
    _get_mime_type,
    derive_source_honeypot,
    scan_payloads_by_range,
)


class TestDeriveSourceHoneypot:
    """Tests for derive_source_honeypot()."""

    def test_extracts_top_level_dir(self) -> None:
        """Should return the first path component relative to base_dir."""
        result = derive_source_honeypot("/data/dionaea/binaries/sample.bin", "/data")
        assert result == "dionaea"

    def test_extracts_cowrie(self) -> None:
        """Should work for any honeypot name."""
        result = derive_source_honeypot("/data/cowrie/downloads/evil.sh", "/data")
        assert result == "cowrie"

    def test_returns_unknown_when_not_under_base(self) -> None:
        """Should return 'unknown' when the file is outside the base dir."""
        result = derive_source_honeypot("/other/random/file.bin", "/data")
        assert result == "unknown"

    def test_returns_unknown_for_file_directly_in_base(self) -> None:
        """A file directly under base_dir has no honeypot parent — should return 'unknown'."""
        result = derive_source_honeypot("/data/file.bin", "/data")
        assert result == "unknown"


class TestGetMimeTypeEdgeCases:
    """Tests for _get_mime_type edge cases."""

    def test_returns_unknown_when_mime_is_none(self) -> None:
        """When magic.Magic init fails, mime=None is passed — should return 'unknown'."""
        result = _get_mime_type(Path("/any/file.bin"), mime=None)
        assert result == "unknown"


class TestScanPayloadsByRange:
    """Unit tests for scan_payloads_by_range()."""

    def test_nonexistent_directory_yields_nothing(self) -> None:
        """A directory that doesn't exist should yield zero results."""
        results = list(
            scan_payloads_by_range(
                directory="/nonexistent/path",
                start_ts=0,
                end_ts=time.time(),
                base_dir="/nonexistent",
            ),
        )
        assert results == []

    def test_filters_by_timestamp_range(self) -> None:
        """Only files with mtime in [start_ts, end_ts] should be yielded."""
        with tempfile.TemporaryDirectory() as td:
            honeypot_dir = Path(td) / "dionaea" / "binaries"
            honeypot_dir.mkdir(parents=True)

            recent = honeypot_dir / "recent.bin"
            recent.write_bytes(b"new malware")

            old = honeypot_dir / "old.bin"
            old.write_bytes(b"old malware")
            old_time = time.time() - 7200
            os.utime(old, (old_time, old_time))

            now = time.time()
            with patch("app.scanner.magic.Magic", side_effect=magic.MagicException("no magic")):
                results = list(
                    scan_payloads_by_range(
                        directory=honeypot_dir,
                        start_ts=now - 60,
                        end_ts=now + 60,
                        base_dir=td,
                    ),
                )

            assert len(results) == 1
            assert results[0]["source_honeypot"] == "dionaea"

    def test_includes_source_honeypot_in_output(self) -> None:
        """Each yielded dict should contain a 'source_honeypot' key."""
        with tempfile.TemporaryDirectory() as td:
            cowrie_dir = Path(td) / "cowrie" / "downloads"
            cowrie_dir.mkdir(parents=True)
            (cowrie_dir / "payload.sh").write_bytes(b"#!/bin/bash")

            now = time.time()
            with patch("app.scanner.magic.Magic", side_effect=magic.MagicException("no magic")):
                results = list(
                    scan_payloads_by_range(
                        directory=cowrie_dir,
                        start_ts=now - 60,
                        end_ts=now + 60,
                        base_dir=td,
                    ),
                )

            assert len(results) == 1
            assert results[0]["source_honeypot"] == "cowrie"

    def test_skips_files_where_hashing_fails(self) -> None:
        """If compute_hashes returns {}, the file should be silently skipped."""
        with tempfile.TemporaryDirectory() as td:
            honeypot_dir = Path(td) / "dionaea" / "binaries"
            honeypot_dir.mkdir(parents=True)
            (honeypot_dir / "broken.bin").write_bytes(b"content")

            now = time.time()
            with (
                patch("app.scanner.magic.Magic", side_effect=magic.MagicException("no magic")),
                patch("app.scanner.compute_hashes", return_value={}),
            ):
                results = list(
                    scan_payloads_by_range(
                        directory=honeypot_dir,
                        start_ts=now - 60,
                        end_ts=now + 60,
                        base_dir=td,
                    ),
                )

            assert results == []

    def test_oserror_on_stat_is_skipped(self) -> None:
        """Files that raise OSError on stat() should be skipped, not crash."""
        with tempfile.TemporaryDirectory() as td:
            honeypot_dir = Path(td) / "dionaea" / "binaries"
            honeypot_dir.mkdir(parents=True)
            f = honeypot_dir / "disappearing.bin"
            f.write_bytes(b"now you see me")

            now = time.time()
            with (
                patch("app.scanner.magic.Magic", side_effect=magic.MagicException("no magic")),
                patch.object(Path, "stat", side_effect=OSError("permission denied")),
            ):
                results = list(
                    scan_payloads_by_range(
                        directory=honeypot_dir,
                        start_ts=now - 60,
                        end_ts=now + 60,
                        base_dir=td,
                    ),
                )

            assert results == []

    def test_permission_error_on_listing_is_skipped(self) -> None:
        """An unreadable directory should yield nothing rather than raise."""
        with tempfile.TemporaryDirectory() as td:
            honeypot_dir = Path(td) / "dionaea" / "binaries"
            honeypot_dir.mkdir(parents=True)
            (honeypot_dir / "unreachable.bin").write_bytes(b"content")

            now = time.time()
            with (
                patch("app.scanner.magic.Magic", side_effect=magic.MagicException("no magic")),
                patch.object(Path, "iterdir", side_effect=PermissionError(13, "Permission denied")),
            ):
                results = list(
                    scan_payloads_by_range(
                        directory=honeypot_dir,
                        start_ts=now - 60,
                        end_ts=now + 60,
                        base_dir=td,
                    ),
                )

            assert results == []


class TestMetadataCache:
    """Unit tests for metadata caching in app.scanner."""

    def setup_method(self) -> None:
        """Clear the metadata cache before each test."""
        _compute_cached_metadata.cache_clear()

    def teardown_method(self) -> None:
        """Clear the metadata cache after each test."""
        _compute_cached_metadata.cache_clear()

    def test_cache_hit_skips_recomputing_hashes_and_mime(self) -> None:
        """Repeated lookups for unchanged (path, mtime, size) should hit cache."""
        with tempfile.TemporaryDirectory() as td:
            payload = Path(td) / "sample.bin"
            payload.write_bytes(b"hello payload")
            stat_result = payload.stat()
            fake_hashes = {"md5": "a" * 32, "sha1": "b" * 40, "sha256": "c" * 64}

            with (
                patch("app.scanner.compute_hashes", return_value=fake_hashes) as mock_hash,
                patch("app.scanner._get_mime_type", return_value="application/octet-stream") as mock_mime,
                patch("app.scanner.magic.Magic", side_effect=magic.MagicException("no magic")),
            ):
                first = _extract_metadata(payload, stat_result.st_mtime, stat_result.st_size)
                second = _extract_metadata(payload, stat_result.st_mtime, stat_result.st_size)

            assert first == second
            assert mock_hash.call_count == 1
            assert mock_mime.call_count == 1

    def test_cache_recomputes_when_mtime_or_size_changes(self) -> None:
        """Changing mtime or size must miss the cache and recompute metadata."""
        with tempfile.TemporaryDirectory() as td:
            payload = Path(td) / "sample.bin"
            payload.write_bytes(b"hello payload")
            stat_result = payload.stat()
            fake_hashes = {"md5": "a" * 32, "sha1": "b" * 40, "sha256": "c" * 64}

            with (
                patch("app.scanner.compute_hashes", return_value=fake_hashes) as mock_hash,
                patch("app.scanner.magic.Magic", side_effect=magic.MagicException("no magic")),
            ):
                _extract_metadata(payload, stat_result.st_mtime, stat_result.st_size)
                _extract_metadata(payload, stat_result.st_mtime + 1.0, stat_result.st_size)
                _extract_metadata(payload, stat_result.st_mtime + 1.0, stat_result.st_size + 5)

            assert mock_hash.call_count == 3

    def test_failed_hash_reads_are_not_cached(self) -> None:
        """Transient hash failures returning {} must not be cached."""
        with tempfile.TemporaryDirectory() as td:
            payload = Path(td) / "sample.bin"
            payload.write_bytes(b"hello payload")
            stat_result = payload.stat()
            fake_hashes = {"md5": "a" * 32, "sha1": "b" * 40, "sha256": "c" * 64}

            with (
                patch("app.scanner.compute_hashes", side_effect=[{}, fake_hashes]) as mock_hash,
                patch("app.scanner.magic.Magic", side_effect=magic.MagicException("no magic")),
            ):
                first = _extract_metadata(payload, stat_result.st_mtime, stat_result.st_size)
                second = _extract_metadata(payload, stat_result.st_mtime, stat_result.st_size)

            assert first is None
            assert second is not None
            assert second["sha256"] == "c" * 64
            assert mock_hash.call_count == 2

    def test_returned_dict_is_a_copy_and_does_not_mutate_cache(self) -> None:
        """Caller mutations like source_honeypot or locator must not leak into cache."""
        with tempfile.TemporaryDirectory() as td:
            payload = Path(td) / "sample.bin"
            payload.write_bytes(b"hello payload")
            stat_result = payload.stat()
            fake_hashes = {"md5": "a" * 32, "sha1": "b" * 40, "sha256": "c" * 64}

            with (
                patch("app.scanner.compute_hashes", return_value=fake_hashes),
                patch("app.scanner.magic.Magic", side_effect=magic.MagicException("no magic")),
            ):
                first = _extract_metadata(payload, stat_result.st_mtime, stat_result.st_size)
                assert first is not None
                first["source_honeypot"] = "mutated"
                first["locator"] = "mutated/sample.bin"
                second = _extract_metadata(payload, stat_result.st_mtime, stat_result.st_size)

            assert second is not None
            assert "source_honeypot" not in second
            assert "locator" not in second
