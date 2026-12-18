"""Versioned command and permission contracts (single registry)."""
VERSION = "0.1.4.post1"
REGISTRY = {
    "read": ("file","folder","permission","mount","log","chain","task"),
    "write": ("file","folder","permission","mount","approval","config"),
    "delete": ("file","folder","mount","session"),
    "exec": ("file","task"),
    "search": ("file","content","resource","log","chain"),
    "control": ("task","session","service"),
    "help": ("command","error","schema"),
}
GUIDES = {
    "ACCOUNT_INVALID": (2,"Use 3–40 permitted account characters."),
    "PASSWORD_INVALID": (2,"Choose a password of 8–128 characters."),
    "PASSWORD_MISMATCH": (2,"Enter the same password twice."),
    "ACCOUNT_EXISTS": (2,"Sign in or choose a different account."),
    "LOGIN_RATE_LIMIT": (3,"Wait five minutes before signing in again."),
    "LOGIN_FAILED": (3,"Check the account and password, then try again."),
    "CLI_ROOT_UNKNOWN": (2,"Use cluster help command ALL."),
    "CLI_FATHER_UNKNOWN": (2,"Use cluster help command ROOT."),
    "CLI_CHILD_REQUIRED": (2,"Provide an explicit mount alias, relative path or ID."),
    "CLI_OPTION_UNKNOWN": (2,"Check the command's supported options."),
    "INVALID_ARGUMENT": (2,"Check the command schema and argument types."),
    "AUTH_REQUIRED": (3,"Connect with an authorized session."),
    "ACCESS_DENIED": (3,"Ask the Owner to review the scope; do not bypass it."),
    "PERMISSION_DENIED": (3,"Read effective permission; request Owner action."),
    "APPROVAL_REQUIRED": (7,"Wait for Owner approval, then retry the same operation ID and payload."),
    "APPROVAL_DENIED": (3,"Do not retry the denied operation."),
    "MASK_INVALID": (2,"Each Q/A pair must be 00, 01 or 10."),
    "PATH_OUT_OF_SCOPE": (4,"Use a valid mount:/relative/path without traversal or links."),
    "RESOURCE_NOT_FOUND": (4,"List the authorized parent folder."),
    "RESOURCE_EXISTS": (4,"Choose a new resource; do not overwrite silently."),
    "POLICY_VERSION_CONFLICT": (4,"Read permission again and use the current policy version."),
    "VERSION_CONFLICT": (4,"Read the current file version and review changes."),
    "OPERATION_CONFLICT": (4,"Use a fresh operation ID for a different payload."),
    "COMMIT_UNCERTAIN": (6,"Inspect the task and file; never blindly repeat the mutation."),
    "CLOUD_UNAVAILABLE": (5,"Check the configured cloud reader locally; do not expose credentials."),
    "AUDIT_UNAVAILABLE": (5,"Stop operations and repair durable logging."),
    "SANDBOX_UNAVAILABLE": (3,"Execution is disabled until OS isolation is verified."),
    "NOT_IMPLEMENTED": (5,"This capability is not included in this milestone."),
    "RESOURCE_TOO_LARGE": (4,"Use a smaller test resource."),
    "IO_ERROR": (5,"Review the filesystem and service status."),
    "GATEWAY_UNAVAILABLE": (5,"Check the local service; inspect task status before retrying."),
}
class ClusterError(Exception):
    def __init__(self, code, message, **details):
        super().__init__(message); self.code=code; self.details=details
    def as_dict(self):
        exit_code, guide=GUIDES.get(self.code,(5,"Check service diagnostics."))
        return {"code":self.code,"message":str(self),"guide":guide,"exit_code":exit_code,
                "safe_to_retry":False, **self.details}
def fail(code,message,**details): raise ClusterError(code,message,**details)
from .Plugin.P02_Permission.Task.masks import valid_mask, decision
