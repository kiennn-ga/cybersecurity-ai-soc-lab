# Lists the DLLs loaded into the LSA process, to confirm that the password filter
# installed by the identity vendor's update is loaded after the reboot.
& tasklist.exe /m /fi "IMAGENAME eq lsass.exe"
