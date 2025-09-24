import json
import os
import requests
from django.conf import settings
from django.core.management.base import BaseCommand
from dotenv import load_dotenv
from licenses.services import crypto, utils

class Command(BaseCommand):
    help = "Provision this local server with Central license server."

    def add_arguments(self, parser):
        parser.add_argument("--config", default="central_config.json", help="Path to license config.json")
        parser.add_argument("--outdir", default="./license_data", help="Directory to save keys/config")

    def handle(self, *args, **options):
        config_path = options["config"]
        outdir = options["outdir"]

        # 1. Load base config.json
        if not os.path.exists(config_path):
            self.stderr.write(f"❌ config.json not found at {config_path}")
            return

        with open(config_path) as f:
            base_config = json.load(f)

        license_id = base_config["license_id"]

        # 2. Load CENTRAL_URL from .env
        load_dotenv()
        central_url = getattr(settings, "CENTRAL_URL", "http://localhost:8000")
        if not central_url:
            self.stderr.write("❌ CENTRAL_URL not set in .env")
            return
        central_url = central_url.rstrip("/")

        # 3. Generate host_id
        host_id = utils.generate_host_id()
        self.stdout.write(self.style.NOTICE(f"🔑 Host ID: {host_id}"))

        # 4. Generate Local keypair
        os.makedirs(outdir, exist_ok=True)

        local_private, local_public = crypto.generate_keypair()
        priv_path = os.path.join(outdir, "local_private.pem")
        pub_path = os.path.join(outdir, "local_public.pem")

        crypto.save_private_key(local_private, priv_path)
        crypto.save_public_key(local_public, pub_path)

        self.stdout.write(self.style.SUCCESS(f"✅ Local keypair saved at {outdir}"))

        # 5. Call Central Provision API
        local_pub_pem = open(pub_path).read()
        resp = requests.post(
            f"{central_url}/api/local/provision/",
            json={
                "license_id": license_id,
                "local_pubkey": local_pub_pem,
                "machine_uuid": host_id,
            },
            timeout=15,
        )

        if resp.status_code != 201:
            self.stderr.write(f"❌ Provision failed: {resp.status_code} {resp.text}")
            return

        data = resp.json()

        # 6. Merge with base config and save license_config.json
        final_config = {
            **base_config,  # includes central_pubkey and other metadata
            "local_id": data["local_id"],
            "machine_uuid": host_id,
            "provisioning_jwt": data["provisioning_jwt"],
            "local_private_key_path": priv_path,
            "local_public_key_path": pub_path,
        }

        # explicitly carry over central_pubkey for runtime verification
        final_config["central_pubkey"] = base_config.get("central_pubkey")

        cfg_path = os.path.join(outdir, "license_config.json")
        with open(cfg_path, "w") as f:
            json.dump(final_config, f, indent=2)

        self.stdout.write(self.style.SUCCESS(f"✅ Provisioned successfully. Config saved to {cfg_path}"))
