import plistlib
from pathlib import Path

from click.testing import CliRunner

import pyimg4
from pyimg4.__main__ import cli


def test_im4m(IM4M: bytes) -> None:
    im4m = pyimg4.IM4M(IM4M)

    assert (
        im4m.apnonce.hex()
        == '0123456789012345678901234567890123456789012345678901234567890123'
    )

    assert im4m.chip_id == 0x8015
    assert im4m.ecid == 0x0123456789012
    assert im4m.sepnonce.hex() == '0123456789012345678901234567890123456789'

    assert len(im4m.properties) == 11
    assert len(im4m.images) == 35


def test_im4m_verify_skips_cryptex_components(IM4M: bytes, tmp_path: Path) -> None:
    im4m = pyimg4.IM4M(IM4M)
    im4m_path = tmp_path / 'IM4M'
    im4m_path.write_bytes(IM4M)

    manifest_entries = {img.fourcc: {'Digest': img.digest} for img in im4m.images[:3]}
    manifest_entries['Cryptex1,AppOS'] = {'Digest': b'\x00' * 48}
    manifest_entries['Cryptex1,SystemOS'] = {'Digest': b'\xff' * 48}

    build_manifest = {
        'BuildIdentities': [
            {
                'ApBoardID': hex(im4m.board_id),
                'ApChipID': hex(im4m.chip_id),
                'Info': {
                    'DeviceClass': 'd22ap',
                    'BuildNumber': '20B110',
                    'RestoreBehavior': 'Erase',
                },
                'Manifest': manifest_entries,
            }
        ]
    }
    manifest_path = tmp_path / 'BuildManifest.plist'
    manifest_path.write_bytes(plistlib.dumps(build_manifest))

    runner = CliRunner()
    result = runner.invoke(
        cli,
        ['im4m', 'verify', '-i', str(im4m_path), '-b', str(manifest_path), '-v'],
    )
    assert result.exit_code == 0
    assert 'Image4 manifest was successfully validated' in result.output
    assert (
        'Component: Cryptex1,AppOS is a Cryptex component, skipping...' in result.output
    )


def test_im4m_verify_rejects_missing_non_cryptex_component(
    IM4M: bytes, tmp_path: Path
) -> None:
    im4m = pyimg4.IM4M(IM4M)
    im4m_path = tmp_path / 'IM4M'
    im4m_path.write_bytes(IM4M)

    build_manifest = {
        'BuildIdentities': [
            {
                'ApBoardID': hex(im4m.board_id),
                'ApChipID': hex(im4m.chip_id),
                'Info': {
                    'DeviceClass': 'd22ap',
                    'BuildNumber': '20B110',
                    'RestoreBehavior': 'Erase',
                },
                'Manifest': {
                    'AOP': {'Digest': b'\x11' * 48},
                },
            }
        ]
    }
    manifest_path = tmp_path / 'BuildManifest.plist'
    manifest_path.write_bytes(plistlib.dumps(build_manifest))

    runner = CliRunner()
    result = runner.invoke(
        cli,
        ['im4m', 'verify', '-i', str(im4m_path), '-b', str(manifest_path), '-v'],
    )
    assert result.exit_code == 0
    assert (
        'Image4 manifest is not valid for the provided build manifest!' in result.output
    )
