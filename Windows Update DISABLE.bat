@echo off
reg.exe add "HKLM\Software\Microsoft\Windows\CurrentVersion\DeliveryOptimization\Config" /v DODownloadMode /t REG_DWORD /d 0 /f
reg.exe add "HKLM\Software\Microsoft\Windows\CurrentVersion\DriverSearching" /v DontSearchWindowsUpdate /t REG_DWORD /d 1 /f
reg.exe add "HKLM\Software\Microsoft\Windows\CurrentVersion\DriverSearching" /v SearchOrderConfig /t REG_DWORD /d 0 /f
reg.exe add "HKLM\Software\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update" /v IncludeRecommendedUpdates /t REG_DWORD /d 0 /f
reg.exe add "HKLM\Software\Microsoft\WindowsUpdate\UX\Settings" /v ExcludeWUDriversInQualityUpdate /t REG_DWORD /d 1 /f
reg.exe add "HKLM\Software\Microsoft\WindowsUpdate\UX\Settings" /v UxOption /t REG_DWORD /d 1 /f
reg.exe add "HKLM\Software\Microsoft\WindowsUpdate\UX\Settings" /v FlightSettingsMaxPauseDays /t REG_DWORD /d 10000 /f
reg.exe add "HKLM\Software\Policies\Microsoft\Windows\DriverSearching" /v DontSearchWindowsUpdate /t REG_DWORD /d 1 /f
reg.exe add "HKLM\Software\Policies\Microsoft\Windows\DriverSearching" /v SearchOrderConfig /t REG_DWORD /d 0 /f
reg.exe add "HKLM\Software\Policies\Microsoft\Windows\DeliveryOptimization" /v DODownloadMode /t REG_DWORD /d 0 /f
reg.exe add "HKLM\Software\Policies\Microsoft\Windows\WindowsUpdate" /v DisableWindowsUpdateAccess /t REG_DWORD /d 0 /f
reg.exe add "HKLM\Software\Policies\Microsoft\Windows\WindowsUpdate" /v DoNotConnectToWindowsUpdateInternetLocations /t REG_DWORD /d 1 /f
reg.exe add "HKLM\Software\Policies\Microsoft\Windows\WindowsUpdate" /v ExcludeWUDriversInQualityUpdate /t REG_DWORD /d 1 /f
reg.exe add "HKLM\Software\Policies\Microsoft\Windows\WindowsUpdate" /v SetDisableUXWUAccess /t REG_DWORD /d 1 /f
reg.exe add "HKLM\Software\Policies\Microsoft\Windows\WindowsUpdate" /v DisableOSUpgrade /t REG_DWORD /d 1 /f
reg.exe add "HKLM\Software\Policies\Microsoft\Windows\WindowsUpdate" /v DeferFeatureUpdates /t REG_DWORD /d 1 /f
reg.exe add "HKLM\Software\Policies\Microsoft\Windows\WindowsUpdate" /v DeferFeatureUpdatesPeriodInDays /t REG_DWORD /d 365 /f
reg.exe add "HKLM\Software\Policies\Microsoft\Windows\WindowsUpdate" /v DeferQualityUpdates /t REG_DWORD /d 1 /f
reg.exe add "HKLM\Software\Policies\Microsoft\Windows\WindowsUpdate" /v DeferQualityUpdatesPeriodInDays /t REG_DWORD /d 30 /f
reg.exe add "HKLM\Software\Policies\Microsoft\Windows\WindowsUpdate" /v WUServer /t REG_SZ /d "http://127.0.0.1" /f
reg.exe add "HKLM\Software\Policies\Microsoft\Windows\WindowsUpdate" /v WUStatusServer /t REG_SZ /d "http://127.0.0.1" /f
reg.exe add "HKLM\Software\Policies\Microsoft\Windows\WindowsUpdate\AU" /v NoAutoUpdate /t REG_DWORD /d 1 /f
reg.exe add "HKLM\Software\Policies\Microsoft\Windows\WindowsUpdate\AU" /v AUOptions /t REG_DWORD /d 1 /f
reg.exe add "HKLM\Software\Policies\Microsoft\Windows\WindowsUpdate\AU" /v UseWUServer /t REG_DWORD /d 1 /f
reg.exe add "HKLM\Software\Policies\Microsoft\Windows\WindowsUpdate\AU" /v NoAutoRebootWithLoggedOnUsers /t REG_DWORD /d 1 /f
reg.exe add "HKLM\Software\Policies\Microsoft\Windows\WindowsStore" /v AutoDownload /t REG_DWORD /d 2 /f
reg.exe add "HKLM\Software\Policies\Microsoft\Windows\Gwx" /v DisableGwx /t REG_DWORD /d 1 /f
reg.exe add "HKLM\Software\Policies\Microsoft\MRT" /v DontOfferThroughWUAU /t REG_DWORD /d 1 /f
reg.exe add "HKLM\System\CurrentControlSet\Services\BITS" /v Start /t REG_DWORD /d 4 /f
reg.exe add "HKLM\System\CurrentControlSet\Services\DoSvc" /v Start /t REG_DWORD /d 4 /f
reg.exe add "HKLM\System\CurrentControlSet\Services\UsoSvc" /v Start /t REG_DWORD /d 4 /f
reg.exe add "HKLM\System\CurrentControlSet\Services\WaaSMedicSvc" /v Start /t REG_DWORD /d 4 /f
reg.exe add "HKLM\System\CurrentControlSet\Services\wuauserv" /v Start /t REG_DWORD /d 4 /f
reg.exe add "HKLM\System\CurrentControlSet\Services\uhssvc" /v Start /t REG_DWORD /d 4 /f
reg.exe add "HKLM\System\CurrentControlSet\Services\sedsvc" /v Start /t REG_DWORD /d 4 /f
sc.exe config wuauserv start= disabled
sc.exe config UsoSvc start= disabled
sc.exe config WaaSMedicSvc start= disabled
sc.exe config BITS start= disabled
sc.exe config DoSvc start= disabled
sc.exe config uhssvc start= disabled
sc.exe config sedsvc start= disabled
schtasks.exe /Change /TN "\Microsoft\Windows\WindowsUpdate\AUFirmwareInstall" /Disable
schtasks.exe /Change /TN "\Microsoft\Windows\WindowsUpdate\AUScheduledInstall" /Disable
schtasks.exe /Change /TN "\Microsoft\Windows\WindowsUpdate\AUSessionConnect" /Disable
schtasks.exe /Change /TN "\Microsoft\Windows\WindowsUpdate\Automatic App Update" /Disable
schtasks.exe /Change /TN "\Microsoft\Windows\WindowsUpdate\Scheduled Start" /Disable
schtasks.exe /Change /TN "\Microsoft\Windows\WindowsUpdate\sih" /Disable
schtasks.exe /Change /TN "\Microsoft\Windows\WindowsUpdate\sihboot" /Disable
schtasks.exe /Change /TN "\Microsoft\Windows\WindowsUpdate\sihpostreboot" /Disable
schtasks.exe /Change /TN "\Microsoft\Windows\UpdateOrchestrator\Schedule Scan" /Disable
schtasks.exe /Change /TN "\Microsoft\Windows\UpdateOrchestrator\Schedule Scan Static Task" /Disable
schtasks.exe /Change /TN "\Microsoft\Windows\UpdateOrchestrator\Schedule Maintenance Work" /Disable
schtasks.exe /Change /TN "\Microsoft\Windows\UpdateOrchestrator\Schedule Work" /Disable
schtasks.exe /Change /TN "\Microsoft\Windows\UpdateOrchestrator\Schedule Wake To Work" /Disable
schtasks.exe /Change /TN "\Microsoft\Windows\UpdateOrchestrator\USO_UxBroker" /Disable
schtasks.exe /Change /TN "\Microsoft\Windows\UpdateOrchestrator\UpdateModelTask" /Disable
schtasks.exe /Change /TN "\Microsoft\Windows\UpdateOrchestrator\Reboot" /Disable
schtasks.exe /Change /TN "\Microsoft\Windows\UpdateOrchestrator\Reboot_AC" /Disable
schtasks.exe /Change /TN "\Microsoft\Windows\UpdateOrchestrator\Reboot_Battery" /Disable
schtasks.exe /Change /TN "\Microsoft\Windows\UpdateOrchestrator\Report policies" /Disable
schtasks.exe /Change /TN "\Microsoft\Windows\UpdateOrchestrator\Refresh Settings" /Disable
schtasks.exe /Change /TN "\Microsoft\Windows\UpdateOrchestrator\Start Oobe Expedite Work" /Disable
schtasks.exe /Change /TN "\Microsoft\Windows\UpdateOrchestrator\StartOobeAppsScan_LicenseAccepted" /Disable
schtasks.exe /Change /TN "\Microsoft\Windows\UpdateOrchestrator\StartOobeAppsScanAfterUpdate" /Disable
schtasks.exe /Change /TN "\Microsoft\Windows\UpdateOrchestrator\Backup Scan" /Disable
schtasks.exe /Change /TN "\Microsoft\Windows\WaaSMedic\PerformRemediation" /Disable
schtasks.exe /Change /TN "\Microsoft\Windows\InstallService\ScanForUpdates" /Disable
schtasks.exe /Change /TN "\Microsoft\Windows\InstallService\ScanForUpdatesAsUser" /Disable
schtasks.exe /Change /TN "\Microsoft\Windows\InstallService\SmartRetry" /Disable
schtasks.exe /Change /TN "\Microsoft\Windows\InstallService\WakeUpAndContinueUpdates" /Disable
schtasks.exe /Change /TN "\Microsoft\Windows\InstallService\WakeUpAndScanForUpdates" /Disable
schtasks.exe /Change /TN "\Microsoft\Windows\Servicing\StartComponentCleanup" /Disable
schtasks.exe /Change /TN "\Microsoft\Windows\Management\Provisioning\Retry" /Disable
schtasks.exe /Change /TN "\Microsoft\Windows\Flighting\OneSettings\RefreshCache" /Disable
schtasks.exe /Change /TN "\Microsoft\Windows\Flighting\FeatureConfig\ReconcileFeatures" /Disable
schtasks.exe /Change /TN "\Microsoft\Windows\Flighting\FeatureConfig\UsageDataFlushing" /Disable
schtasks.exe /Change /TN "\Microsoft\Windows\Flighting\FeatureConfig\UsageDataReporting" /Disable
powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "Get-ScheduledTask | Where-Object { $_.TaskName -like '*InstallService*' -or $_.TaskName -like '*UpdateOrchestrator*' -or $_.TaskName -like '*UpdateAssistant*' -or $_.TaskName -like '*WaaSMedic*' -or $_.TaskName -like '*WindowsUpdate*' -or $_.TaskName -like '*Windows10Upgrade*' -or $_.TaskName -like '*Windows11Upgrade*' } | ForEach-Object { try { Unregister-ScheduledTask -TaskName $_.TaskName -Confirm:$false -ErrorAction Stop; Write-Host 'Removed:' $_.TaskName } catch { Write-Host 'Failed:' $_.TaskName } }"
powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "Get-ScheduledTask | Where-Object { $_.TaskPath -like '*\UpdateOrchestrator\*' -or $_.TaskPath -like '*\WaaSMedic\*' -or $_.TaskPath -like '*\InstallService\*' -or $_.TaskPath -like '*\WindowsUpdate\*' -or $_.TaskPath -like '*\UpdateAssistant\*' } | ForEach-Object { try { Unregister-ScheduledTask -TaskName $_.TaskName -TaskPath $_.TaskPath -Confirm:$false -ErrorAction Stop; Write-Host 'Removed:' $_.TaskName } catch { Write-Host 'Failed:' $_.TaskName } }"


pause
::RESTORE
@echo off
reg.exe delete "HKLM\Software\Policies\Microsoft\Windows\WindowsUpdate" /f
reg.exe delete "HKLM\Software\Policies\Microsoft\Windows\DriverSearching" /f
reg.exe delete "HKLM\Software\Policies\Microsoft\Windows\DeliveryOptimization" /f
reg.exe delete "HKLM\Software\Policies\Microsoft\Windows\Gwx" /f
reg.exe delete "HKLM\Software\Policies\Microsoft\MRT" /f
reg.exe delete "HKLM\Software\Policies\Microsoft\Windows\WindowsStore" /v AutoDownload /f
reg.exe delete "HKLM\Software\Microsoft\Windows\CurrentVersion\DeliveryOptimization\Config" /v DODownloadMode /f
reg.exe delete "HKLM\Software\Microsoft\Windows\CurrentVersion\DriverSearching" /v DontSearchWindowsUpdate /f
reg.exe add "HKLM\Software\Microsoft\Windows\CurrentVersion\DriverSearching" /v SearchOrderConfig /t REG_DWORD /d 1 /f
reg.exe delete "HKLM\Software\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update" /v IncludeRecommendedUpdates /f
reg.exe delete "HKLM\Software\Microsoft\WindowsUpdate\UX\Settings" /v ExcludeWUDriversInQualityUpdate /f
reg.exe delete "HKLM\Software\Microsoft\WindowsUpdate\UX\Settings" /v FlightSettingsMaxPauseDays /f
reg.exe add "HKLM\Software\Microsoft\WindowsUpdate\UX\Settings" /v UxOption /t REG_DWORD /d 0 /f
reg.exe add "HKLM\System\CurrentControlSet\Services\wuauserv" /v Start /t REG_DWORD /d 2 /f
reg.exe add "HKLM\System\CurrentControlSet\Services\WaaSMedicSvc" /v Start /t REG_DWORD /d 2 /f
reg.exe add "HKLM\System\CurrentControlSet\Services\BITS" /v Start /t REG_DWORD /d 2 /f
reg.exe add "HKLM\System\CurrentControlSet\Services\UsoSvc" /v Start /t REG_DWORD /d 2 /f
reg.exe add "HKLM\System\CurrentControlSet\Services\UsoSvc" /v DelayedAutostart /t REG_DWORD /d 1 /f
reg.exe add "HKLM\System\CurrentControlSet\Services\DoSvc" /v Start /t REG_DWORD /d 2 /f
reg.exe add "HKLM\System\CurrentControlSet\Services\DoSvc" /v DelayedAutostart /t REG_DWORD /d 1 /f
sc.exe config wuauserv start= demand
sc.exe config WaaSMedicSvc start= demand
sc.exe config BITS start= demand
sc.exe config UsoSvc start= delayed-auto
sc.exe config DoSvc start= delayed-auto
sc.exe config uhssvc start= auto
sc.exe config sedsvc start= auto
schtasks.exe /Change /TN "\Microsoft\Windows\WindowsUpdate\AUFirmwareInstall" /Enable
schtasks.exe /Change /TN "\Microsoft\Windows\WindowsUpdate\AUScheduledInstall" /Enable
schtasks.exe /Change /TN "\Microsoft\Windows\WindowsUpdate\AUSessionConnect" /Enable
schtasks.exe /Change /TN "\Microsoft\Windows\WindowsUpdate\Automatic App Update" /Enable
schtasks.exe /Change /TN "\Microsoft\Windows\WindowsUpdate\Scheduled Start" /Enable
schtasks.exe /Change /TN "\Microsoft\Windows\WindowsUpdate\sih" /Enable
schtasks.exe /Change /TN "\Microsoft\Windows\WindowsUpdate\sihboot" /Enable
schtasks.exe /Change /TN "\Microsoft\Windows\WindowsUpdate\sihpostreboot" /Enable
schtasks.exe /Change /TN "\Microsoft\Windows\UpdateOrchestrator\Schedule Scan" /Enable
schtasks.exe /Change /TN "\Microsoft\Windows\UpdateOrchestrator\Schedule Scan Static Task" /Enable
schtasks.exe /Change /TN "\Microsoft\Windows\UpdateOrchestrator\Schedule Maintenance Work" /Enable
schtasks.exe /Change /TN "\Microsoft\Windows\UpdateOrchestrator\Schedule Work" /Enable
schtasks.exe /Change /TN "\Microsoft\Windows\UpdateOrchestrator\Schedule Wake To Work" /Enable
schtasks.exe /Change /TN "\Microsoft\Windows\UpdateOrchestrator\USO_UxBroker" /Enable
schtasks.exe /Change /TN "\Microsoft\Windows\UpdateOrchestrator\UpdateModelTask" /Enable
schtasks.exe /Change /TN "\Microsoft\Windows\UpdateOrchestrator\Reboot" /Enable
schtasks.exe /Change /TN "\Microsoft\Windows\UpdateOrchestrator\Reboot_AC" /Enable
schtasks.exe /Change /TN "\Microsoft\Windows\UpdateOrchestrator\Reboot_Battery" /Enable
schtasks.exe /Change /TN "\Microsoft\Windows\UpdateOrchestrator\Report policies" /Enable
schtasks.exe /Change /TN "\Microsoft\Windows\UpdateOrchestrator\Refresh Settings" /Enable
schtasks.exe /Change /TN "\Microsoft\Windows\UpdateOrchestrator\Start Oobe Expedite Work" /Enable
schtasks.exe /Change /TN "\Microsoft\Windows\UpdateOrchestrator\StartOobeAppsScan_LicenseAccepted" /Enable
schtasks.exe /Change /TN "\Microsoft\Windows\UpdateOrchestrator\StartOobeAppsScanAfterUpdate" /Enable
schtasks.exe /Change /TN "\Microsoft\Windows\UpdateOrchestrator\Backup Scan" /Enable
schtasks.exe /Change /TN "\Microsoft\Windows\WaaSMedic\PerformRemediation" /Enable
schtasks.exe /Change /TN "\Microsoft\Windows\InstallService\ScanForUpdates" /Enable
schtasks.exe /Change /TN "\Microsoft\Windows\InstallService\ScanForUpdatesAsUser" /Enable
schtasks.exe /Change /TN "\Microsoft\Windows\InstallService\SmartRetry" /Enable
schtasks.exe /Change /TN "\Microsoft\Windows\InstallService\WakeUpAndContinueUpdates" /Enable
schtasks.exe /Change /TN "\Microsoft\Windows\InstallService\WakeUpAndScanForUpdates" /Enable
schtasks.exe /Change /TN "\Microsoft\Windows\Servicing\StartComponentCleanup" /Enable
schtasks.exe /Change /TN "\Microsoft\Windows\Management\Provisioning\Retry" /Enable
schtasks.exe /Change /TN "\Microsoft\Windows\Flighting\OneSettings\RefreshCache" /Enable
schtasks.exe /Change /TN "\Microsoft\Windows\Flighting\FeatureConfig\ReconcileFeatures" /Enable
schtasks.exe /Change /TN "\Microsoft\Windows\Flighting\FeatureConfig\UsageDataFlushing" /Enable
schtasks.exe /Change /TN "\Microsoft\Windows\Flighting\FeatureConfig\UsageDataReporting" /Enable
gpupdate.exe /force
usoclient.exe StartScan
