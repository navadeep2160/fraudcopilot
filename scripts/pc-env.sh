# Source this file from an x86-64 Linux checkout after following docs/PC_RUNBOOK.md.
_fc_root="$(git rev-parse --show-toplevel)" || return 1
export FC_REFERENCE_MODELS="${FC_REFERENCE_MODELS:-$_fc_root/workspace/fraudcopilot-reference/models}"
export FC_REFERENCE_INPUTS="${FC_REFERENCE_INPUTS:-$_fc_root/workspace/fraudcopilot-reference/inputs}"
export FC_VM_KERNEL="${FC_VM_KERNEL:-$_fc_root/workspace/guest-kernel}"
export FC_VM_INSPECTOR="${FC_VM_INSPECTOR:-$_fc_root/workspace/guest-inspect}"
export FC_VM_BUSYBOX="${FC_VM_BUSYBOX:-$(command -v busybox)}"
export PYTHONPATH="$_fc_root/src" OPENBLAS_NUM_THREADS=1
export FC_LOCAL_MODEL="${FC_LOCAL_MODEL:-qwen2.5-coder:7b}" FC_LOCAL_BACKEND="${FC_LOCAL_BACKEND:-ollama}"
mkdir -p "$_fc_root/workspace" || return 1
if [[ ! -s "$_fc_root/workspace/analyst.key" ]]; then
    (umask 077; set -o noclobber; python3 -c 'import secrets; print(secrets.token_urlsafe(32))' > "$_fc_root/workspace/analyst.key") || return 1
fi
FC_CASE_KEY="$(<"$_fc_root/workspace/analyst.key")"
export FC_CASE_KEY
unset _fc_root
