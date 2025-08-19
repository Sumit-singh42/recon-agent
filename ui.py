from typing import Dict, Any
import gradio as gr

from mmclient import MythomaxClient
from agent import ReconAgent, AgentConfig
from utilities import in_allowlist_cidr
def _build_agent(scope: str, endpoint: str, model: str, auto_approve: bool, read_only: bool):
    client = MythomaxClient(endpoint=endpoint, model=model)
    cfg = AgentConfig(scope_cidr=scope, auto_approve=auto_approve, read_only=read_only)
    return ReconAgent(cfg, client)


def launch_ui():
    with gr.Blocks() as demo:
        gr.Markdown("## 🔍 ReconAgent — Semi‑Autonomous (Mythomax)\nHuman‑in‑the‑loop recon with ARP + nmap. **Authorized scope only.**")

        with gr.Row():
            scope = gr.Textbox(label="Scope CIDR", value="192.168.1.0/24")
            endpoint = gr.Textbox(label="LLM Endpoint", value="http://localhost:1234/v1/chat/completions")
            model = gr.Textbox(label="Model Name", value="mythomax")
        with gr.Row():
            auto_approve = gr.Checkbox(label="Auto‑approve active scans", value=False)
            read_only = gr.Checkbox(label="Read‑only (disable active scans)", value=False)

        with gr.Row():
            propose_btn = gr.Button("Propose Next Step")
            exec_btn = gr.Button("Execute Proposed Step")
            reset_btn = gr.Button("Reset Session")

        proposal_json = gr.JSON(label="LLM Proposal")
        last_result = gr.JSON(label="Last Result")
        all_results = gr.JSON(label="Accumulated Results (saved to recon_results.json)")
        status = gr.Markdown()

        state_agent = gr.State()
        state_proposal = gr.State()

        def do_reset():
            return None, None, None, "Session reset."

        def do_propose(scope_v, endpoint_v, model_v, auto_v, ro_v, agent_obj):
            try:
                if not in_allowlist_cidr(scope_v):
                    return agent_obj, None, "", "Scope not in default allowlist (RFC1918)."
                agent = agent_obj or _build_agent(scope_v, endpoint_v, model_v, auto_v, ro_v)
                proposal = agent.propose_next_step()
                return agent, proposal, "", "Proposal ready. Review and execute."
            except Exception as e:
                return agent_obj, None, "", f" {e}"

        def do_execute(agent_obj, proposal_obj):
            if agent_obj is None:
                return agent_obj, proposal_obj, {}, {}, "No session. Propose first."
            result = agent_obj.execute_proposal(proposal_obj)
            results = agent_obj.get_results()
            return agent_obj, proposal_obj, result, results, "Executed (or blocked)."

        propose_btn.click(
            fn=do_propose,
            inputs=[scope, endpoint, model, auto_approve, read_only, state_agent],
            outputs=[state_agent, proposal_json, last_result, status],
        )

        exec_btn.click(
            fn=do_execute,
            inputs=[state_agent, state_proposal],
            outputs=[state_agent, state_proposal, last_result, all_results, status],
        )

        def capture_proposal(p):
            return p

        proposal_json.change(fn=capture_proposal, inputs=proposal_json, outputs=state_proposal)
        reset_btn.click(fn=do_reset, outputs=[state_agent, state_proposal, last_result, status])

    demo.launch(server_name="127.0.0.1", server_port=7860 , share=False)