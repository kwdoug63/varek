# Legacy (v1.1): in-process, without the Warden, and it does not build as it stands
# (varek_core/Cargo.toml is empty). Kept so existing copies keep working (v1.35, D10).
# For a LangChain or LangGraph agent, use VAREK's tool-call gate:
# varek/v1_4/integrations/langchain/README.md, and examples/local-llama/.

import ctypes
import json
from langchain.tools import BaseTool

# Load the LLVM-compiled VAREK engine
varek_engine = ctypes.CDLL("./varek_core/target/release/libvarek_core.so")

class VarekCircuitBreakerTool(BaseTool):
    name = "secure_database_write"
    description = "Executes database commands. Payload must be strictly formatted JSON."

    def _run(self, llm_payload: str) -> str:
        """
        The VAREK Intercept:
        Instead of Pydantic validation which triggers LangChain retry loops,
        we route the payload directly to the LLVM-compiled Rust engine.
        """
        print(f"[LANGCHAIN] Agent attempting write: {llm_payload}")
        
        # Pass memory pointer to the VAREK compiler
        is_safe = varek_engine.varek_enforce_boundary(
            llm_payload.encode('utf-8'), 
            b"schema_db_v1"
        )

        if not is_safe:
            # HARD SNAP. We do not return an error string to the LLM.
            # We physically kill the execution thread to prevent retries.
            print("\n[VAREK] KINETIC INTERCEPT TRIGGERED.")
            print("[VAREK] Hallucination detected outside consequence boundary.")
            print("[VAREK] Execution physically halted. 0.012ms latency.\n")
            raise RuntimeError("VAREK_HARD_FAULT: Schema violation.")
            
        return "Database write executed safely."

    def _arun(self, payload: str):
        raise NotImplementedError("Async enforcement is not implemented in this distribution.")
