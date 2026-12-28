"""Does this match what you're seeing?  —  sf-smartwatch symptom reproduction.

    python -m pytest tests/test_symptoms.py -q
    python tests/test_symptoms.py

Uses the real public API on small example inputs you can edit to match your own case.
"""
import sf_smartwatch as sw

def check_symptom_coupling_density_rises_with_chatter():
    """SYMPTOM: agents talk more and more and you have no number for it."""
    calm = sw.density_micro(messages=80,  possible_pairs=10, window_ms=1000)
    busy = sw.density_micro(messages=800, possible_pairs=10, window_ms=1000)
    assert busy > calm
    return calm, busy


# --- pytest entry points (assertions live in the check_* functions above) ---
def test_symptom_coupling_density_rises_with_chatter():
    check_symptom_coupling_density_rises_with_chatter()


if __name__ == "__main__":
    print("=" * 72)
    print("sf-smartwatch — do these symptoms match yours?")
    print("=" * 72)
    calm, busy = check_symptom_coupling_density_rises_with_chatter()
    print("\n[1] 'Agents talk more and more and I have no number for it.'")
    print(f"    80 msgs/window  -> density {calm}")
    print(f"    800 msgs/window -> density {busy}  -> a measurable early-warning signal, not hindsight")
    print("\nEdit the inputs above to match your own case and re-run.")
    print("ALL CHECKS PASSED - demonstrated on these example inputs.")
    print("(The control fired on these cases; engineering validity, not a field-efficacy claim.)")
