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
    # Fetch the API key from the environment/hosting vault dynamically
    if "GEMINI_API_KEY" not in os.environ:
        api_key = os.getenv("GEMINI_API_KEY")
        if not api_key:
            raise ValueError(
                "GEMINI_API_KEY not found. Please set it in your local environment "
                "variables or add it to your Streamlit Advanced Secrets panel."
            )
        os.environ["GEMINI_API_KEY"] = api_key

    config = LocalAgentConfig(
        system_instructions=(
            "You are a Senior Cyber Threat Intel Analyst. You will be given a batch of multiple articles. "
            "Analyze all of them together. For each article, extract CVEs, run 'check_environment_cves' if they exist, "
            "and run 'check_technology_keywords'. Return the output as a clear structured breakdown for each article "
            "so the user can distinguish the results easily."
        ),
        tools=[check_environment_cves, check_technology_keywords]
    )
    
    # 📦 FREE TIER FIX: Bundle all articles into a single multi-article prompt string
    batched_prompt = "Please analyze the following batch of threat intelligence items:\n\n"
    for idx, item in enumerate(MOCK_FEED_ARTICLES):
        batched_prompt += f"--- ITEM #{idx+1} ---\nSource: {item['source']}\nTitle: {item['title']}\nContent: {item['body']}\n\n"
    
    async with Agent(config) as agent:
        # This makes exactly ONE API request for the entire feed
        response = await agent.chat(batched_prompt)
        
        full_analysis_text = ""
        async for token in response:
            full_analysis_text += token
            
    return full_analysis_text

if st.button("🔄 Sync & Poll Threat Channels"):
    with st.spinner("Antigravity executing a single batched multi-agent prompt..."):
        try:
            # Execute the single consolidated batch request
            batch_result = asyncio.run(analyze_feed_with_agent())
            st.success("Sync Complete!")
            st.markdown("---")
            
            # Display the combined analyst overview on screen
            st.subheader("📋 Consolidated Threat Analysis Report")
            st.info(batch_result)
            
        except Exception as e:
            st.error(f"An error occurred during execution: {e}")
