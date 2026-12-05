-- When an operator disabled this principal; NULL means enabled. A disabled principal cannot sign
-- in, and its sessions, preview access and API keys are refused until an operator enables it
-- again. Disabling also ends its sessions in the same transaction. A nullable column with no
-- default is a catalog-only change, so existing rows are not rewritten.
ALTER TABLE principals ADD COLUMN disabled_at timestamptz;
