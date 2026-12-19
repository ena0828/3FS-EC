target_add_test(test_client hf3fs_api storage-client meta-client meta mgmtd ec-client test-fabric-lib admin-cli)

# Keep journal cancellation interception in this test executable only.
target_link_options(test_client PRIVATE "LINKER:--wrap=fsync")
