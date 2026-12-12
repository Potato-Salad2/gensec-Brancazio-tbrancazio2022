import argparse
import asyncio
import os

from dotenv import load_dotenv
from langchain_google_genai import ChatGoogleGenerativeAI

from agent.mcp_client import create_client, load_tools
from agent.report import print_report
from agent.workflow import build_workflow

load_dotenv()


def read_arguments():
    parser = argparse.ArgumentParser(description="Investigate suspicious IP addresses with an AI agent.")
    parser.add_argument("ips", nargs="*", help="one or more IP addresses")
    parser.add_argument("--file", help="text file with one IP address per line")
    args = parser.parse_args()

    ips = list(args.ips)
    if args.file:
        with open(args.file) as file:
            for line in file:
                ip = line.split("#")[0].strip()
                if ip:
                    ips.append(ip)
    return ips


def create_model():
    api_key = os.getenv("GOOGLE_API_KEY", "").strip()
    if not api_key or api_key.startswith("your_"):
        raise SystemExit("GOOGLE_API_KEY is missing. Get one at https://aistudio.google.com/apikey and add it to .env")
    model_name = os.getenv("GEMINI_MODEL") or os.getenv("GOOGLE_MODEL") or "gemini-3.5-flash-lite"
    return ChatGoogleGenerativeAI(model=model_name, api_key=api_key, max_retries=2)


async def investigate(workflow, ip):
    print(f"\nInvestigating {ip} ...")
    state = await workflow.ainvoke({"ip_input": ip})
    print_report(state)


async def main():
    ips = read_arguments()
    model = create_model()

    async with create_client().session("threat_intel") as session:
        tools = await load_tools(session)
        print(f"Connected to the MCP server. Tools found: {', '.join(tool.name for tool in tools)}")
        workflow = build_workflow(session, tools, model)

        if ips:
            for ip in ips:
                await investigate(workflow, ip)
            return

        print("Type an IP address to investigate, or 'quit' to exit.")
        while True:
            ip = input("\nIP> ").strip()
            if ip.lower() in ("quit", "exit", "q"):
                break
            if ip:
                await investigate(workflow, ip)


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except (KeyboardInterrupt, EOFError):
        print("\nBye.")
