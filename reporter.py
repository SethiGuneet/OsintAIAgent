from pathlib import Path
from datetime import datetime
from langchain_ollama import ChatOllama


class Reporter:

    def __init__(self, model: str = "qwen2.5:3b"):

        self.llm = ChatOllama(
            model=model,
            temperature=0
        )

    def generate_summary(
        self,
        objective: str,
        findings: list,
        reasoning_history: list
    ) -> str:

        prompt = f"""
            You are a senior OSINT analyst.

            An autonomous OSINT investigation has completed.

            Your task is to analyze all collected intelligence and produce a concise but insightful intelligence summary.

            Investigation Objective:
            {objective}

            Investigation Reasoning History:
            {reasoning_history}

            Collected Findings:
            {findings}

            Produce an analyst-style summary covering:

            1. What assets were discovered
            2. Important infrastructure findings
            3. DNS observations
            4. SSL/TLS observations
            5. Relationships between discovered assets
            6. Interesting or unusual findings
            7. Potential attack surface indicators
            8. Intelligence gaps
            9. Recommended next investigative actions

            Do NOT simply repeat tool outputs.

            Synthesize the findings and explain why they matter.

            Write naturally as an OSINT analyst.
        """

        response = self.llm.invoke(prompt)

        return response.content

    def save_summary(
        self,
        summary: str,
        output_dir: str = "reports"
    ) -> str:

        Path(output_dir).mkdir(
            parents=True,
            exist_ok=True
        )

        timestamp = datetime.now().strftime(
            "%Y%m%d_%H%M%S"
        )

        report_path = (
            f"{output_dir}/"
            f"{timestamp}.md"
        )

        with open(
            report_path,
            "w",
            encoding="utf-8"
        ) as f:

            f.write("# OSINT Investigation Summary\n\n")
            f.write(summary)

        return report_path

    def generate_and_save(
        self,
        objective: str,
        findings: list,
        reasoning_history: list
    ):

        summary = self.generate_summary(
            objective=objective,
            findings=findings,
            reasoning_history=reasoning_history
        )

        self.save_summary(
            summary=summary
        )