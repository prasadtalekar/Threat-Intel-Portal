# ==========================================
# UI RUNTIME INTERACTION BUTTON
# ==========================================
if st.button("🔄 Sync & Poll Threat Channels"):
    status_box = st.empty()
    
    status_box.info("🕵️ Harvesting indexing queues across 6 live threat channels...")
    discovered_links = execute_pipeline_harvest()
    
    if not discovered_links:
        st.error("Could not fetch index pages. Verify active connection status.")
    else:
        st.success(f"Found {len(discovered_links)} live threat entries! Deep scanning records now...")
        
        scanned_results = []
        progress_bar = st.progress(0)
        
        for i, (src, head, url) in enumerate(discovered_links):
            status_box.info(f"Deep Scanning ({i+1}/{len(discovered_links)}): {head[:50]}...")
            record = scan_and_classify_article(src, head, url)
            scanned_results.append(record)
            progress_bar.progress((i + 1) / len(discovered_links))
            
        status_box.success(f"Successfully processed all {len(scanned_results)} threats!")
        
        st.subheader(f"📊 Live Threat Monitoring Table ({len(scanned_results)} Rows)")
        ui_df = pd.DataFrame([
            {
                "Source": r["source"],
                "Category": r["category"],
                "Headline": r["headline"],
                "Detected CVEs": ", ".join(r["cves"]) if r["cves"] else "None"
            } for r in scanned_results
        ])
        
        # -----------------------------------------------------------------
        # UPDATED: Added column configuration to shrink the first two columns
        # -----------------------------------------------------------------
        st.dataframe(
            ui_df, 
            use_container_width=True,
            column_config={
                "Source": st.column_config.Column(
                    "Source",
                    width="small",  # Matches the length of channel strings
                    help="Threat Intelligence Feed Origin Channel"
                ),
                "Category": st.column_config.Column(
                    "Category",
                    width="small",  # Compact width matching threat categories
                    help="Automated categorization based on payload text parsing"
                ),
                "Headline": st.column_config.Column(
                    "Headline",
                    width="large"   # Allows the title to take up remaining viewport layout space
                ),
                "Detected CVEs": st.column_config.Column(
                    "Detected CVEs",
                    width="medium"
                )
            }
        )
        # -----------------------------------------------------------------
        
        with st.spinner("Synthesizing executive briefing report..."):
            try:
                ai_briefing = asyncio.run(generate_ai_assessment(scanned_results))
                st.markdown("---")
                st.subheader("📋 Executive Threat Analysis Briefing")
                st.markdown(ai_briefing)
            except Exception as e:
                st.warning(f"AI operational warning: {e}. All data table fields were compiled successfully above.")
