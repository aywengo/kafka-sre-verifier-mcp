---
layout: post
tags:
  - kafka
  - racks
title: Rack layout of the example environment
kind: note
component: kafka
---
Brokers are spread over three racks so that a replica set never sits in one rack.

Moving a replica to another rack is a reassignment and needs the topic owner to agree.
