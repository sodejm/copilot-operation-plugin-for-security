"""Review declared Linux control-coverage evidence; never inspect a host."""

from pathlib import Path

from safe_reader import run


def summarize(value):
    coverage = value.get("coverage")
    observations = value.get("observations")
    if not isinstance(coverage, dict) or not isinstance(observations, list) or len(observations) > 2_000:
        raise ValueError
    states = {"assessed": 0, "not_assessed": 0}
    for surface, state in coverage.items():
        if not isinstance(surface, str) or not surface or state not in states:
            raise ValueError
        states[state] += 1
    configured = 0
    for observation in observations:
        if not isinstance(observation, dict) or not isinstance(observation.get("surface"), str):
            raise ValueError
        if observation["surface"] not in coverage or not isinstance(observation.get("configuration"), str):
            raise ValueError
        configured += 1
    return {"control_surface_count": len(coverage), "coverage_state_counts": states, "observation_count": configured}


if __name__ == "__main__":
    raise SystemExit(run("host-linux-privilege-boundaries", summarize, Path(__file__).with_name("fixture.json")))
