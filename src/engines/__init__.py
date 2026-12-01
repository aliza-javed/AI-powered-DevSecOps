from src.engines.base_engine import BaseEngine, EngineContext, EngineError
from src.engines.nuclei_engine import NucleiEngine
from src.engines.semgrep_engine import SemgrepEngine
from src.engines.zap_engine import ZapEngine

ENGINES: dict[str, type[BaseEngine]] = {
    "zap": ZapEngine,
    "nuclei": NucleiEngine,
    "semgrep": SemgrepEngine,
}

__all__ = ["ENGINES", "BaseEngine", "EngineContext", "EngineError"]
