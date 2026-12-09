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
                expect(page.locator('#proposal-preview')).to_contain_text('account_fingerprint')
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
                form.get_by_role('button', name='Run verification').click()
                expect(page.locator('#decision h2')).to_have_text('PASS')
                form.locator('[name=file]').set_input_files({"name": "synthetic-swap.csv", "mimeType": "text/csv", "buffer": b"BACS,123456,87654321,Example Supplies,1.01,INV1\n"})
                form.locator('[name=maker_passphrase]').fill('synthetic-maker-password')
                form.get_by_role('button', name='Run verification').click()
                expect(page.locator('#decision h2')).to_have_text('BLOCK FAIL CLOSED')
                expect(page.locator('#findings')).to_contain_text('R01_ACCOUNT_CHANGED')
                if os.environ.get('BATCHSEAL_SCREENSHOT'):
                    page.screenshot(path=os.environ['BATCHSEAL_SCREENSHOT'], full_page=True)
                page.get_by_role('button', name='Clear selection & secrets').click()
                expect(page.locator('#decision')).to_be_hidden()
                page.set_viewport_size({"width": 390, "height": 844})
                page.get_by_role('button', name='Overview', exact=True).click()
                assert page.evaluate('document.documentElement.scrollWidth <= innerWidth')
                assert not errors, errors
                assert not external, external
                browser.close()
        finally:
            srv.shutdown();srv.server_close();thread.join(timeout=5)
    print('Browser E2E: creation, proposal, approval, checkpoint, PASS, substitution BLOCK, secret clearing, responsive layout and zero external requests passed.')


if __name__ == '__main__':
    run()
