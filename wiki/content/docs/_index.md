---
title: Documentation
toc: false
sidebar:
  open: true
---

This wiki describes the Docker image itself: how to install it on Unraid, what is in it, and how it is tested.

The [manual of ocpanel](https://docs.ocpanel.app/) describes everything else. It explains how to install the server, add users, connect devices, set up the firewall, and solve problems. The steps for this image are on the tab **Docker** of each page.

{{< cards >}}
  {{< card link="run-on-unraid/" title="Run The Image On Unraid" subtitle="Install the server with the template for Unraid." icon="server" >}}
  {{< card link="upgrade-from-1x/" title="Upgrade From Version 1" subtitle="Change from version 1 to the current version, and keep your users and certificates." icon="arrow-circle-up" >}}
  {{< card link="how-the-image-stays-current/" title="What The Image Contains" subtitle="Read which programs are in the image, which tag you should use, and how you build the image yourself." icon="cube" >}}
  {{< card link="tests/" title="How The Image Is Tested" subtitle="Read what is tested before an image is published, and run the tests yourself." icon="clipboard-check" >}}
  {{< card link="security-checks/" title="How The Security Is Checked" subtitle="Read which scanners and attacks each release has to pass." icon="shield-check" >}}
{{< /cards >}}
