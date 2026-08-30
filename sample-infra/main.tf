# Risk 1: Security group open to entire internet on SSH

resource "aws_security_group" "app_sg" {
  name        = "app-server-sg"
  description = "Security group for app server"

  ingress {
    description = "SSH access"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

# Risk 2: S3 bucket with no protection against accidental deletion

resource "aws_s3_bucket" "data_bucket" {
  bucket = "infra-risk-copilot-demo-data"
}

# Safe resource: SSH restricted to a specific network, not the entire internet

resource "aws_security_group" "safe_sg" {
  name        = "safe-server-sg"
  description = "Security group with properly restricted SSH access"

  ingress {
    description = "SSH access from office network only"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["203.0.113.0/24"]
  }
}
