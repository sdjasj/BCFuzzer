"""Abstract PlatformAdapter interface (Paper Sec. 4: narrow target adapter layer)."""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import List

from bcfuzzer.core.models import (
    ConfigItem,
    ConfigPlacement,
    ExecutionObservation,
    InteractionSeed,
)
from bcfuzzer.core.utils import PortAllocator


class PlatformAdapter(ABC):
    """Target blockchain adapter bridging BCFuzzer core to concrete binaries & RPCs."""

    platform_name: str = ""
    profiles: List[str] = []
    max_controlled_nodes: int = 1

    def __init__(self, port_allocator: PortAllocator):
        self.port_allocator = port_allocator

    @abstractmethod
    def get_config_schema(self) -> List[ConfigItem]:
        """Return typed ConfigItems (including coupled dependency groups) for this platform."""

    @abstractmethod
    def get_interaction_corpus(self) -> List[InteractionSeed]:
        """Return tagged distributed interaction seeds D = T U M U L for this platform."""

    @abstractmethod
    def execute_test(
        self,
        placement: ConfigPlacement,
        interaction: InteractionSeed,
    ) -> ExecutionObservation:
        """Deploy/mutate cluster according to placement c, check admission, run interaction d, return observation."""
