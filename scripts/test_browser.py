"""Real Chromium synthetic Practice and public inspector journeys. No remote requests."""
import json
import os
from pathlib import Path
import tempfile
import threading
from playwright.sync_api import sync_playwright, expect
from batchseal.desktop.server import create_local_server


def run():
    with tempfile.TemporaryDirectory() as directory:
        srv, port = create_local_server(0, Path(directory))
        thread = threading.Thread(target=srv.serve_forever, daemon=True)
        thread.start()
        try:
            with sync_playwright() as p:
                browser = p.chromium.launch()
                context = browser.new_context(accept_downloads=True, viewport={"width": 1440, "height": 1100})
                page = context.new_page()
                errors, external = [], []
                page.on("pageerror", lambda e: errors.append(str(e)))
                page.on("request", lambda r: external.append(r.url) if not r.url.startswith((f"http://127.0.0.1:{port}/", "blob:")) else None)
                page.goto(f"http://127.0.0.1:{port}/")
                page.get_by_role("button", name="+ Create client vault").click()
                form = page.locator('#create-form')
                for name, value in {"client_name": "Synthetic Alpha", "client_slug": "alpha", "maker_passphrase": "synthetic-maker-password", "approver_passphrase": "synthetic-approver-password", "admin_passphrase": "synthetic-recovery-password"}.items():
                    form.locator(f'[name={name}]').fill(value)
                form.get_by_role('button', name='Create isolated vault').click()
                expect(page.locator('#client-label')).to_contain_text('Synthetic Alpha')
                expect(form.locator('[name=maker_passphrase]')).to_have_value('')
                page.get_by_role('button', name='Beneficiaries & approval').click()
                form = page.locator('#propose-form')
                form.locator('[name=verifier]').fill('Synthetic reviewer')
                form.locator('[name=maker_passphrase]').fill('synthetic-maker-password')
                form.get_by_role('button', name='Create blinded proposal').click()
                expect(page.locator('#proposal-preview')).to_contain_text('Account fingerprint:')
                expect(page.locator('#proposal-preview')).not_to_contain_text('12345678')
                form = page.locator('#approve-form')
                form.locator('[name=approver_passphrase]').fill('synthetic-approver-password')
                form.locator('[name=confirmed]').check()
                form.get_by_role('button', name='Countersign reviewed proposal').click()
                expect(page.locator('#status')).to_contain_text('Approved.')
                page.get_by_role('button', name='Trust & recovery', exact=True).click()
                with page.expect_download() as downloaded:
                    page.get_by_role('button', name='Export candidate for independent review').click()
                cp = Path(directory) / 'external-reviewed-checkpoint.json'
                downloaded.value.save_as(cp)
                form = page.locator('#checkpoint-form')
                form.locator('[name=file]').set_input_files(cp)
                form.locator('[name=confirmation]').fill('alpha')
                form.get_by_role('button', name='Import reviewed checkpoint').click()
                expect(page.locator('#trust-state')).to_have_text('CURRENT REVIEWED CHECKPOINT')
                page.get_by_role('button', name='Verify a payment file', exact=True).click()
                form = page.locator('#verify-form')
                form.locator('[name=file]').set_input_files({"name": "synthetic.csv", "mimeType": "text/csv", "buffer": b"BACS,123456,12345678,Example Supplies,1.01,INV1\n"})
                form.locator('[name=maker_passphrase]').fill('synthetic-maker-password')
                form.locator('summary').click()
                form.locator('[name=approver_passphrase]').fill('synthetic-approver-password')
                form.get_by_role('button', name='Run verification').click()
                expect(page.locator('#decision h2')).to_have_text('PASS')
                form.locator('[name=file]').set_input_files({"name": "synthetic-swap.csv", "mimeType": "text/csv", "buffer": b"BACS,123456,87654321,Example Supplies,1.01,INV1\n"})
                form.locator('[name=maker_passphrase]').fill('synthetic-maker-password')
                form.get_by_role('button', name='Run verification').click()
                expect(page.locator('#decision h2')).to_have_text('BLOCK FAIL CLOSED')
                expect(page.locator('#findings')).to_contain_text('R01_ACCOUNT_CHANGED')
                page.get_by_role('button', name='History & incidents', exact=True).click()
                form = page.locator('#review-form')
                form.locator('[name=record_id]').select_option(index=1)
                form.locator('[name=note]').fill('Synthetic account substitution investigated; file rejected.')
                form.get_by_role('button', name='Record review without changing decision').click()
                expect(page.locator('#history-list')).to_contain_text('Reviewed; decision unchanged')
                form = page.locator('#export-form')
                form.locator('[name=approver_passphrase]').fill('synthetic-approver-password')
                with page.expect_download() as pack_download:
                    form.get_by_role('button', name='Download signed evidence pack').click()
                pack_path = Path(directory) / 'evidence.zip'
                pack_download.value.save_as(pack_path)
                from batchseal.audit.pack import verify_compliance_pack
                assert verify_compliance_pack(pack_path, trusted_checkpoint=json.loads(cp.read_text()))[0]
                page.get_by_role('button', name='Trust & recovery', exact=True).click()
                form = page.locator('#backup-form')
                form.locator('[name=backup_passphrase]').fill('synthetic-backup-password')
                with page.expect_download() as backup_download:
                    form.get_by_role('button', name='Download encrypted backup').click()
                backup_path = Path(directory) / 'synthetic.bsbackup'
                backup_download.value.save_as(backup_path)
                archive_form = page.locator('#archive-form')
                archive_form.locator('[name=confirmation]').fill('alpha')
                archive_form.get_by_role('button', name='Archive client', exact=True).click()
                expect(page.locator('#status')).to_contain_text('archived.')
                form = page.locator('#restore-form')
                form.locator('[name=client_slug]').fill('recovered')
                form.locator('[name=file]').set_input_files(backup_path)
                form.locator('[name=backup_passphrase]').fill('synthetic-backup-password')
                form.locator('[name=checkpoint]').set_input_files(cp)
                form.locator('[name=confirmation]').fill('recovered')
                form.get_by_role('button', name='Restore new client vault').click()
                expect(page.locator('#client-label')).to_contain_text('/ recovered')
                expect(page.locator('#trust-state')).to_contain_text('CHECKPOINT MISSING OR STALE')
                form = page.locator('#archive-form')
                form.locator('[name=confirmation]').fill('recovered')
                form.get_by_role('button', name='Archive client', exact=True).click()
                expect(page.locator('#status')).to_contain_text('archived.')
                form.locator('[name=confirmation]').fill('recovered')
                form.get_by_role('button', name='Restore archived client').click()
                expect(page.locator('#status')).to_contain_text('restored to active.')
                page.get_by_role('button', name='Beneficiaries & approval').click()
                page.locator('#propose-form [name=payee_name]').fill('CLIENT A UNFINISHED DRAFT')
                page.locator('#propose-form [name=maker_passphrase]').fill('synthetic-secret-draft')
                page.locator('#client').select_option('alpha')
                expect(page.locator('#client-label')).to_contain_text('/ alpha')
                expect(page.locator('#propose-form [name=payee_name]')).to_have_value('Example Supplies')
                expect(page.locator('#propose-form [name=maker_passphrase]')).to_have_value('')
                page.get_by_role('button', name='Overview', exact=True).click()
                if os.environ.get('BATCHSEAL_SCREENSHOT'):
                    page.screenshot(path=os.environ['BATCHSEAL_SCREENSHOT'], full_page=True)
                page.get_by_role('button', name='Clear selection & secrets').click()
                expect(page.locator('#decision')).to_be_hidden()
                page.set_viewport_size({"width": 390, "height": 844})
                page.get_by_role('button', name='Overview', exact=True).click()
                assert page.evaluate('document.documentElement.scrollWidth <= innerWidth')
                menu = page.get_by_role('button', name='Workspace menu')
                expect(menu).to_have_attribute('aria-expanded', 'false')
                menu.click()
                page.locator('[data-panel=history]').click()
                expect(page.locator('#history h1')).to_be_focused()
                expect(menu).to_have_attribute('aria-expanded', 'false')
                menu.click()
                page.get_by_role('button', name='Overview', exact=True).click()
                expect(page.locator('#overview')).to_be_visible()
                assert not errors, errors
                assert not external, external
                browser.close()
        finally:
            srv.shutdown();srv.server_close();thread.join(timeout=5)
    print('Browser E2E: creation, dual approval, checkpoint, PASS/BLOCK, incident review, signed evidence, encrypted backup/restore, archive/unarchive, client draft clearing, responsive layout and zero external requests passed.')


if __name__ == '__main__':
    run()
