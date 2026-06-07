# app.py
import os
import asyncio
import streamlit as st
from google.antigravity import Agent, LocalAgentConfig
from intel_agent import check_environment_cves, check_technology_keywords

st.set_page_config(layout="wide", page_title="Custom Feedly Threat Portal")
st.title("🌐 Enterprise Cyber-Threat Intelligence Feed")
st.subheader("Automated Tech Stack & CVE Blending Engine powered by Google Antigravity")

# Simulated ingested threat data mapping to our live parsers
MOCK_FEED_ARTICLES = [
    {
        "source": "Citrix Support Bulletin",
        "title": "Critical RCE Flaw uncovered in NetScaler Gateway",
        "body": "A critical remote code execution vulnerability identified as CVE-2026-1234 allows unauthenticated control. Enterprise instances using Citrix gateways must patch immediately."
    },
    {
        "source": "The Hacker News",
        "title": "New ransomware wave targeting unpatched legacy systems",
        "body": "Security analysts discovered a new strain of ransomware leveraging macro drops. No platform-specific indicators reported yet."
    }
]

async def analyze_feed_with_agent():
    # SECURE UPDATE: Dynamically fetch the API key from the environment/hosting vault
    if "GEMINI_API_KEY" not in os.environ:
        api_key = os.getenv("GEMINI_API_KEY")
        if not api_key:
            raise ValueError(
                "GEMINI_API_KEY not found. Please set it in your local environment "
                "variables or add it to your Streamlit Advanced Secrets panel."
            )
        os.environ["GEMINI_API_KEY"] = api_key

    # Inject our contextual custom scripts directly into the Antigravity Agent Configuration
    config = LocalAgentConfig(
        system_instructions=(
            "You are a Senior Cyber Threat Intel Analyst. Analyze articles using the provided tools. "
            "For each article, extract all CVEs, run 'check_environment_cves' if any CVEs exist, "
            "and always run 'check_technology_keywords' on the text. Return a clean breakdown."
        ),
        tools=[check_environment_cves, check_technology_keywords]
    )
    
    analyzed_results = []
    async with Agent(config) as agent:
        for item in MOCK_FEED_ARTICLES:
            prompt = f"Analyze this article source: {item['source']}. Title: {item['title']}. Content: {item['body']}"
            response = await agent.chat(prompt)
            
            full_analysis_text = ""
            async for token in response:
                full_analysis_text += token
                
            analyzed_results.append({
                "source": item["source"],
                "title": item["title"],
                "body": item["body"],
                "analysis": full_analysis_text
            })
    return analyzed_results

if st.button("🔄 Sync & Poll Threat Channels"):
    with st.spinner("Antigravity Multi-Agent orchestration executing under-the-hood..."):
        try:
            # Safely spin up the async event loop for the Streamlit process
            results = asyncio.run(analyze_feed_with_agent())
            st.success("Sync Complete!")
            st.markdown("---")
            
            for article in results:
                with st.container():
                    st.markdown(f"**📰 Source:** {article['source']}")
                    st.subheader(article['title'])
                    st.write(article['body'])
                    with st.expander("🔍 View Antigravity Analyst Insights & Matching Metrics"):
                        st.info(article['analysis'])
                    st.markdown("---")
        except Exception as e:
            st.error(f"An error occurred during execution: {e}")
