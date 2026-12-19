from ai_engine import analyze_incident

incident = """
Multiple failed login attempts detected
from an unknown IP address.
"""

result = analyze_incident(incident)

print(result)