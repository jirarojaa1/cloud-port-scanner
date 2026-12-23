from __future__ import annotations

from abc import ABC, abstractmethod
from typing import List

from ..models import CloudAsset


class BaseCloudCollector(ABC):
    """Common interface for Read-Only Public Cloud asset & firewall collectors."""

    provider_name: str

    @abstractmethod
    def collect_assets(self) -> List[CloudAsset]:
        """Return public-facing cloud assets with owner and firewall metadata."""
        raise NotImplementedError
