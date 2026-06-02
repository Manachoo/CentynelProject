import os
import tempfile
import pytest
from src.pipeline.ingest import IngestionPipeline

def test_ingestion_pipeline_ephemeral_cleanup():
    # We will use the current directory as a dummy local repo to clone
    local_repo = os.path.abspath(".")
    
    workspace_path = None
    with IngestionPipeline(repo_url=local_repo) as pipeline:
        workspace_path = pipeline.workspace_path
        assert workspace_path is not None
        assert os.path.exists(workspace_path)
        
        # Verify cloning worked by checking if repo dir exists inside
        assert os.path.exists(os.path.join(workspace_path, "repo"))
        
        # Test heatmap generation
        heatmap = pipeline.generate_sast_heatmap()
        assert heatmap["status"] == "completed"
        assert len(heatmap["hotspots"]) > 0

    # Verify that the context manager cleaned up the directory
    assert workspace_path is not None
    assert not os.path.exists(workspace_path)

def test_ingestion_pipeline_cleanup_on_exception():
    local_repo = os.path.abspath(".")
    workspace_path = None
    
    with pytest.raises(ValueError):
        with IngestionPipeline(repo_url=local_repo) as pipeline:
            workspace_path = pipeline.workspace_path
            assert os.path.exists(workspace_path)
            raise ValueError("Simulated error during execution")

    # Directory should still be cleaned up even if exception is raised
    assert workspace_path is not None
    assert not os.path.exists(workspace_path)
