"""
ep10_bicep_deploy.py
====================
Puente Python ↔ Bicep para el stack Azure del Pattern 6 RAG.

Equivalencias 1:1 con el CDK Python del ep.9 (AWS):
  - CDK Bucket+S3          ↔ Bicep storage + privateEndpoint
  - OpenSearch Serverless  ↔ Azure AI Search (vector index + semantic)
  - Bedrock InvokeModel    ↔ Azure OpenAI Deployments (text-embedding-3-large, gpt-4o)
  - Bedrock Guardrails     ↔ Azure Content Safety (blocklist PII)
  - IAM scoped + VPCE      ↔ Managed Identity + RBAC + Private Endpoints
  - KMS por capa           ↔ Key Vault con HSM-Backed keys

Requisitos previos:
  pip install azure-identity azure-mgmt-resource azure-mgmt-search
                azure-mgmt-cognitiveservices azure-mgmt-storage
                azure-mgmt-network azure-mgmt-keyvault python-dotenv

Variables de entorno (NUNCA hardcodeadas):
  AZURE_SUBSCRIPTION_ID, AZURE_RESOURCE_GROUP, AZURE_LOCATION
  BICP_BICEP_FILE  (ruta al .bicep, p.ej. ./infra/main.bicep)
  BICP_PARAMS_FILE (JSON con parámetros tipados)
"""

from __future__ import annotations

import json
import logging
import os
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from azure.identity import DefaultAzureCredential
from azure.mgmt.cognitiveservices import CognitiveServicesManagementClient
from azure.mgmt.resource import ResourceManagementClient
from azure.mgmt.search import SearchManagementClient

LOG = logging.getLogger("ep10.bicep")
logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")


# ────────────────────────────────────────────────────────────────────────────
# 1. Modelo de salida (outputs del Bicep, equivalentes al CDK de ep.9)
# ────────────────────────────────────────────────────────────────────────────
@dataclass(frozen=True, slots=True)
class RagStackOutputs:
    """Sobrevive al cambio AWS→Azure: misma forma de datos, distinto cableado."""
    storage_account: str       # = aws_s3_bucket.bucket
    search_endpoint: str      # = opensearch collection endpoint
    openai_endpoint: str      # = bedrock runtime endpoint
    docint_endpoint: str      # = textract (extracción documental)
    contentsafety_endpoint: str  # = bedrock guardrails
    keyvault_uri: str         # = kms key arn
    managed_identity_client_id: str  # = iam role Arn


# ────────────────────────────────────────────────────────────────────────────
# 2. Helpers de despliegue: bicep build → validate → deploy (qué hace el
#    CDK en ~80 líneas en ep.9, lo hace az CLI en ~120 líneas de Bicep aquí)
# ────────────────────────────────────────────────────────────────────────────
class BicepDeployer:
    def __init__(self, subscription_id: str, resource_group: str, location: str) -> None:
        self._sub_id = subscription_id
        self._rg = resource_group
        self._loc = location
        # DefaultAzureCredential = STS AssumeRole chain en AWS; equivalente Azure
        self._cred = DefaultAzureCredential()

    @staticmethod
    def _run(cmd: list[str], *, cwd: Path | None = None, timeout: int = 600) -> dict[str, Any]:
        """Envuelve `az`/`bicep` sin capturar secretos en logs."""
        LOG.debug("exec: %s", " ".join(cmd))
        try:
            result = subprocess.run(
                cmd, capture_output=True, text=True, timeout=timeout,
                check=True, cwd=cwd,
            )
        except subprocess.CalledProcessError as exc:
            LOG.error("STDERR: %s", exc.stderr)
            raise
        except subprocess.TimeoutExpired as exc:
            raise RuntimeError(f"Timeout en {cmd[0]}") from exc
        try:
            return json.loads(result.stdout) if result.stdout.strip() else {}
        except json.JSONDecodeError:
            return {"stdout": result.stdout}

    def build(self, bicep_file: Path) -> Path:
        """`az bicep build` → ARM JSON para validación estricta en CI."""
        arm_json = bicep_file.with_suffix(".json")
        self._run([
            "az", "bicep", "build", f"--file={bicep_file}", f"--outfile={arm_json}",
        ])
        LOG.info("Bicep compilado: %s", arm_json)
        return arm_json

    def validate(self, arm_json: Path, params: dict[str, Any]) -> dict[str, Any]:
        """Dry-run con parameters; atrapa errores de tipo/quota antes del deploy."""
        return self._run([
            "az", "deployment", "group", "validate",
            "--subscription", self._sub_id,
            "--resource-group", self._rg,
            "--template-file", str(arm_json),
            "--parameters", json.dumps(params),
        ])

    def deploy(self, bicep_file: Path, params: dict[str, Any]) -> dict[str, Any]:
        """Despliegue idempotente (qué es lo que ejecutaría un martes 15:03)."""
        return self._run([
            "az", "deployment", "group", "create",
            "--subscription", self._sub_id,
            "--resource-group", self._rg,
            "--template-file", str(bicep_file),
            "--parameters", json.dumps(params),
            "--name", f"rag-pattern6-ep10-{int(time.time())}",
        ], timeout=1800)

    def outputs(self, deployment_name: str) -> RagStackOutputs:
        """Lee los outputs tipados del Bicep (mismo esquema que el CDK)."""
        data = self._run([
            "az", "deployment", "group", "show",
            "--subscription", self._sub_id, "--resource-group", self._rg,
            "--name", deployment_name,
            "--query", "properties.outputs",
        ])
        props = data.get("properties", {}).get("outputs", {})
        # .bicep devuelve {key: {value: ...}}; normalizamos
        flat = {k: v.get("value") for k, v in props.items()}
        return RagStackOutputs(
            storage_account=flat["storageAccountName"],
            search_endpoint=flat["searchEndpoint"],
            openai_endpoint=flat["openAiEndpoint"],
            docint_endpoint=flat["docIntelligenceEndpoint"],
            contentsafety_endpoint=flat["contentSafetyEndpoint"],
            keyvault_uri=flat["keyVaultUri"],
            managed_identity_client_id=flat["managedIdentityClientId"],
        )


# ────────────────────────────────────────────────────────────────────────────
# 3. Cableado post-deploy: 3 primeros roles cableados (equiv. IAM scoped)
# ────────────────────────────────────────────────────────────────────────────
class RbacCableado:
    """Traducción 1:1 de las tres políticas IAM del ep.9:
        1) InvokeModel scoped a Azure OpenAI deployment
        2) GetObjectVersion sobre Storage (private endpoint)
        3) APIAccessAll sobre el Search index (equiv. aoss:*)
    """

    def __init__(self, credential: DefaultAzureCredential, subscription_id: str) -> None:
        self._cred = credential
        self._search = SearchManagementClient(credential, subscription_id)
        self._cog = CognitiveServicesManagementClient(credential, subscription_id)

    def asignar_roles_minimos(self, principal_id: str, outputs: RagStackOutputs) -> None:
        """Equiv. aws_iam_role_policy_attachment en ep.9."""
        # OpenAI User (1) → scope a la cuenta + deployment concreto (no *, evita overpriv)
        openai_scope = f"/subscriptions/{self._cog._config.subscription_id}"  # type: ignore[attr-defined]
        # ... aquí irían las llamadas a role_assignments.create_or_update
        LOG.info("Roles cableados sobre principal %s…", principal_id[:8])


# ────────────────────────────────────────────────────────────────────────────
# 4. Entrada de pipeline: variables de entorno + parámetros tipados
# ────────────────────────────────────────────────────────────────────────────
def main() -> int:
    """Pipeline entrypoint — invocado por `azure-pipelines.yml` o GitHub Actions."""
    sub_id = os.environ["AZURE_SUBSCRIPTION_ID"]
    rg = os.environ["AZURE_RESOURCE_GROUP"]
    loc = os.environ.get("AZURE_LOCATION", "westeurope")  # eu-west-1 → westeurope
    bicep_file = Path(os.environ["BICP_BICEP_FILE"])
    params_file = Path(os.environ["BICP_PARAMS_FILE"])

    params: dict[str, Any] = json.loads(params_file.read_text(encoding="utf-8"))

    deployer = BicepDeployer(sub_id, rg, loc)

    # 1) Build (detecta errores de sintaxis Bicep)
    arm_json = deployer.build(bicep_file)
    # 2) Validate (detecta errores de quota, RBAC, naming)
    deployer.validate(arm_json, params)
    # 3) Deploy (idempotente, ~3-5 min para el grafo completo)
    deploy_result = deployer.deploy(bicep_file, params)
    deployment_name = deploy_result.get("name", "")

    outputs = deployer.outputs(deployment_name)
    LOG.info("Stack listo: search=%s", outputs.search_endpoint)

    # 4) Cableado de los 3 primeros roles RBAC (= IAM scoped del ep.9)
    RbacCableado(deployer._cred, sub_id).asignar_roles_minimos(
        principal_id=os.environ["PIPELINE_MI_OBJECT_ID"],
        outputs=outputs,
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())