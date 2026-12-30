variable "name" {
  description = "Prefix for everything this module creates. The guard recognizes the alarm's own parts by it."
  type        = string
  default     = "tamper-alarm"
}

variable "watch_prefix" {
  description = "Watch the functions whose names start with this. The alarm gets no access to any others."
  type        = string
}

variable "email" {
  description = "Where the alarm goes. AWS sends two mails that ask to confirm the address, one for each topic."
  type        = string
}

variable "signer_role_arn" {
  description = "The only role that may sign releases. The role that deploys must not be able to assume it or pass it on: whoever steals that one must not be able to sign."
  type        = string
}

variable "check_every_hours" {
  description = "How often to check everything. Changes are also checked as they happen."
  type        = number
  default     = 1

  validation {
    condition     = var.check_every_hours >= 1 && var.check_every_hours <= 12 && floor(var.check_every_hours) == var.check_every_hours
    error_message = "Use a whole number of hours from 1 to 12."
  }
}

variable "release_lock" {
  description = "How long S3 refuses to delete a release. In COMPLIANCE mode nobody can shorten that, not even the account's owner."
  type = object({
    mode = string
    days = number
  })
  default = {
    mode = "GOVERNANCE"
    days = 365
  }

  validation {
    condition     = contains(["GOVERNANCE", "COMPLIANCE"], var.release_lock.mode)
    error_message = "The mode is GOVERNANCE or COMPLIANCE."
  }
}
